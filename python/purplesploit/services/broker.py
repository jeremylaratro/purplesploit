"""Surface-agnostic execution broker (S2a).

ONE component every surface (web S3, TUI S4) drives to run a capability. Given a
capability id, a registry :class:`~purplesploit.registry.Runtime`, a target/finding,
a resolved ``credential_ref`` and inputs, it runs the registry lifecycle
``describe() -> prepare() -> submit()`` and returns the PUBLIC
:class:`~purplesploit.registry.JobResult`.

Before anything runs it applies three gates, fail-closed:

  1. **Destructive-confirmation gate** -- a capability whose STATIC posture
     (``describe().metadata``) is ``mutating``/``destructive`` is REFUSED unless the
     operator passes ``confirm_destructive=True``. When confirmed for a technique,
     the broker also lifts ``allow_destructive`` on a *per-run* config copy so the
     engine's own fail-closed confirmer can proceed (the shared config is never
     mutated).
  2. **Validation authorizer gate** -- for ``technique`` capabilities the broker
     consults ``runtime.authorizer`` (default
     :class:`AuthorizedLabProvider` keyed on ``config.authorized``); a ``denied``
     verdict refuses the run.
  3. **Engagement authorization** -- OPT-IN: only when a :class:`PolicyEngine` is
     configured AND an ``engagement_id`` is supplied. A :class:`PolicyViolation`
     refuses the run; a granted reservation is released when the run finishes.

A denied gate (or a controlled registry error) yields a SAFE, secret-free,
*incomplete* ``JobResult`` and nothing executes. The broker only ever RETURNS a
``JobResult`` -- it never raises for a gate/prepare/submit outcome, so a surface
renders ``JobResult.to_dict()`` uniformly. The private products stay out-of-band in
the registry's private store; the broker OWNS their lifecycle via
:meth:`private` / :meth:`release`.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from threading import Lock
from typing import Any, Optional

from purplesploit.registry.drivers import RegistryDriver
from purplesploit.registry.registry import CapabilityRegistry
from purplesploit.registry.spec import (JobResult, Runtime, make_job_result,
                                        CapabilityNotFound, InputValidationError,
                                        ReplayError, ProviderError, RegistryError)


@dataclass(frozen=True)
class BrokerDecision:
    """The outcome of the broker's pre-execution gates (no secret)."""
    allowed: bool
    reason: str = "authorized"         # 'authorized'|'destructive_unconfirmed'|
                                       # 'authorizer_denied'|'policy_denied'
    code: str = ""                     # policy-violation code when reason=policy_denied
    reservation: Optional[str] = None
    engagement_id: Optional[str] = None


class ExecutionBroker:
    """Drive the registry lifecycle for any surface, with the shared gates applied."""

    def __init__(self, registry: CapabilityRegistry, *, policy=None, jobs=None):
        self.registry = registry
        self.driver = RegistryDriver(registry)
        self.policy = policy                       # optional core PolicyEngine
        self._jobs = jobs                          # optional services.ValidationJobs (lazy)
        self._tracked: dict[str, JobResult] = {}   # job_id -> JobResult (private-store owner)
        self._lock = Lock()

    # -- discovery passthrough (PUBLIC) -------------------------------------
    def catalog(self, surface_kind: Optional[str] = None) -> list[dict]:
        return self.driver.list(surface_kind)

    def describe(self, cap_id: str) -> dict:
        return self.registry.describe(cap_id).to_dict()

    def form(self, cap_id: str, runtime: Runtime, target_or_finding=None,
             credential_ref=None) -> dict:
        return self.driver.form(cap_id, runtime, target_or_finding, credential_ref)

    # -- the one run path (sync) --------------------------------------------
    def run(self, cap_id: str, runtime: Runtime, *, target_or_finding=None,
            credential_ref=None, inputs: Optional[dict] = None,
            engagement_id: Optional[str] = None,
            confirm_destructive: bool = False) -> JobResult:
        """Gate, then describe->prepare->submit. ALWAYS returns a public JobResult."""
        try:
            spec = self.registry.describe(cap_id)
        except CapabilityNotFound:
            return self._coded(cap_id, "", "error", "capability_not_found")
        except ProviderError as exc:
            return self._coded(cap_id, "", "error", exc.code)

        decision = self._gate(spec, runtime, engagement_id, target_or_finding,
                              credential_ref, confirm_destructive)
        if not decision.allowed:
            return self._denied(spec, decision)

        runtime = self._apply_destructive(spec, runtime, confirm_destructive)
        try:
            prepared = self.registry.prepare(cap_id, runtime, target_or_finding,
                                             credential_ref)
            result = prepared.submit(inputs)
        except InputValidationError as exc:
            return self._coded(cap_id, spec.surface_kind, "incomplete",
                               "input_invalid", detail=str(exc))
        except ReplayError:
            return self._coded(cap_id, spec.surface_kind, "error", "already_submitted")
        except ProviderError as exc:
            return self._coded(cap_id, spec.surface_kind, "error", exc.code)
        except RegistryError:
            return self._coded(cap_id, spec.surface_kind, "error", "prepare_failed")
        finally:
            if decision.reservation is not None:
                self._release_reservation(decision)
        self._track(result)
        return result

    # -- background (existing services job model) ---------------------------
    def submit_background(self, cap_id: str, runtime: Runtime, *,
                          target_or_finding=None, credential_ref=None,
                          inputs: Optional[dict] = None,
                          engagement_id: Optional[str] = None,
                          confirm_destructive: bool = False):
        """Run the lifecycle in a background thread via the existing
        :class:`~purplesploit.services.validation_jobs.ValidationJobs` model.

        Returns the services ``Job``; its ``result`` holds ``JobResult.to_dict()``
        (public only) once terminal. Use for ``execution_mode`` ``background``."""
        jobs = self._ensure_jobs()

        def work(_job):
            result = self.run(cap_id, runtime, target_or_finding=target_or_finding,
                              credential_ref=credential_ref, inputs=inputs,
                              engagement_id=engagement_id,
                              confirm_destructive=confirm_destructive)
            return result.to_dict()

        return jobs.submit(cap_id, work)

    # -- private-store lifecycle (broker-owned) -----------------------------
    def private(self, job_id: str) -> Any:
        """Fetch a tracked job's out-of-band private products (never serialized)."""
        with self._lock:
            result = self._tracked.get(job_id)
        return result.private if result is not None else None

    def release(self, job_id: str) -> None:
        """Release one job's private products and stop tracking it."""
        with self._lock:
            result = self._tracked.pop(job_id, None)
        if result is not None:
            result.release_private()

    def release_all(self) -> None:
        with self._lock:
            tracked = list(self._tracked.values())
            self._tracked.clear()
        for result in tracked:
            result.release_private()

    def tracked_ids(self) -> list[str]:
        with self._lock:
            return list(self._tracked)

    # -- gates --------------------------------------------------------------
    def _gate(self, spec, runtime, engagement_id, target_or_finding,
              credential_ref, confirm_destructive) -> BrokerDecision:
        meta = spec.metadata or {}
        # 1. destructive posture (static). Module posture is unknown at describe
        #    time (None) -> only a KNOWN-True posture gates here.
        if (meta.get("destructive") is True or meta.get("mutating") is True) \
                and not confirm_destructive:
            return BrokerDecision(False, "destructive_unconfirmed")
        # 2. validation authorizer (technique world)
        if spec.surface_kind == "technique":
            if self._authorizer_verdict(runtime, spec) == "denied":
                return BrokerDecision(False, "authorizer_denied")
        # 3. engagement policy (opt-in)
        if (self.policy is not None and getattr(self.policy, "enforce", False)
                and engagement_id):
            from purplesploit.core.policy import PolicyViolation
            request = self._execution_request(spec, engagement_id,
                                              target_or_finding, credential_ref)
            targets = self._targets(spec, target_or_finding, credential_ref)
            try:
                decision = self.policy.authorize(request, targets=targets, reserve=True)
            except PolicyViolation as exc:
                return BrokerDecision(False, "policy_denied", code=exc.code)
            return BrokerDecision(True, "authorized",
                                  reservation=decision.get("reservation"),
                                  engagement_id=engagement_id)
        return BrokerDecision(True, "authorized")

    @staticmethod
    def _authorizer_verdict(runtime, spec) -> str:
        authorizer = getattr(runtime, "authorizer", None)
        if authorizer is None:
            from purplesploit.validation.executors.base import AuthorizedLabProvider
            authorized = getattr(runtime.validation_config, "authorized", True)
            authorizer = AuthorizedLabProvider(
                True if authorized is None else bool(authorized))
        try:
            return authorizer.authorize(
                spec.id, {"capability": spec.id, "class": spec.category})
        except Exception:
            return "denied"            # fail closed on a misbehaving authorizer

    def _execution_request(self, spec, engagement_id, target_or_finding, credential_ref):
        from purplesploit.core.execution import ExecutionRequest
        meta = spec.metadata or {}
        module_path = meta.get("module_path") if spec.surface_kind == "module" else spec.id
        options: dict[str, Any] = {}
        if isinstance(credential_ref, dict):
            if credential_ref.get("domain"):
                options["DOMAIN"] = credential_ref["domain"]
            if credential_ref.get("dc_ip") or credential_ref.get("dcip"):
                options["DC_IP"] = credential_ref.get("dc_ip") or credential_ref.get("dcip")
        return ExecutionRequest(
            module_path=str(module_path or spec.id),
            operation_name=None,
            options=options,
            engagement_id=engagement_id,
            targets=self._targets(spec, target_or_finding, credential_ref),
        )

    @staticmethod
    def _targets(spec, target_or_finding, credential_ref) -> list[str]:
        targets: list[str] = []
        tof = target_or_finding
        if isinstance(tof, dict):
            for key in ("ip", "url", "host", "target", "name"):
                value = tof.get(key)
                if value:
                    targets.append(str(value))
        elif isinstance(tof, str) and tof.strip():
            targets.append(tof.strip())
        host = getattr(tof, "host", None)
        if host:
            targets.append(str(host))
        # de-duplicate, preserve order
        return list(dict.fromkeys(t for t in targets if t))

    def _apply_destructive(self, spec, runtime, confirm_destructive) -> Runtime:
        """When the operator confirmed a destructive/mutating TECHNIQUE, lift
        ``allow_destructive`` on a per-run config copy so the engine's own
        fail-closed confirmer can proceed. The shared base config is untouched."""
        if not confirm_destructive or spec.surface_kind != "technique":
            return runtime
        config = getattr(runtime, "validation_config", None)
        if config is None or getattr(config, "allow_destructive", False):
            return runtime
        try:
            new_config = dataclasses.replace(config, allow_destructive=True)
        except Exception:
            return runtime
        return dataclasses.replace(runtime, validation_config=new_config)

    # -- result builders (secret-free) --------------------------------------
    def _denied(self, spec, decision: BrokerDecision) -> JobResult:
        public = {"capability_id": spec.id, "status": "incomplete",
                  "allowed": False, "reason": decision.reason}
        if decision.code:
            public["code"] = decision.code
        return make_job_result(spec.id, spec.surface_kind, "incomplete",
                               public=public, private=None)

    def _coded(self, cap_id: str, surface_kind: str, status: str,
               error_code: str, detail: Optional[str] = None) -> JobResult:
        public = {"capability_id": cap_id, "status": status, "error_code": error_code}
        if detail:
            public["detail"] = detail
        return make_job_result(cap_id, surface_kind or "", status,
                               public=public, private=None)

    # -- helpers ------------------------------------------------------------
    def _track(self, result: JobResult) -> None:
        with self._lock:
            self._tracked[result.job_id] = result

    def _release_reservation(self, decision: BrokerDecision) -> None:
        if self.policy is not None:
            self.policy.release(decision.engagement_id, decision.reservation)

    def _ensure_jobs(self):
        if self._jobs is None:
            from purplesploit.services.validation_jobs import ValidationJobs
            self._jobs = ValidationJobs()
        return self._jobs
