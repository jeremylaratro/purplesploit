"""Surface-agnostic execution broker (S2a).

ONE component every surface (web S3, TUI S4) drives to run a capability. Given a
capability id, a registry :class:`~purplesploit.registry.Runtime`, a target/finding,
a resolved ``credential_ref`` and inputs, it runs the registry lifecycle
``describe() -> prepare() -> submit()`` and returns a PUBLIC-ONLY result
(:class:`PublicJobResult`). The broker is the web-exposed ENFORCEMENT point, so the
gates below are strict / fail-closed / guard-everything, mirroring the registry's
own structural posture (strict-true comparisons, explicit allowlists, one outer
guard).

Gates, applied in order:

  1. **Destructive-confirmation gate** -- a capability whose STATIC posture
     (``describe().metadata``) is ``mutating``/``destructive`` is REFUSED unless the
     operator passes ``confirm_destructive is True`` (STRICT: a truthy string such as
     ``"false"`` does NOT confirm). When confirmed for such a technique the broker
     lifts ``allow_destructive`` on a *per-run* config copy only (the shared base is
     never mutated) so the engine's own fail-closed confirmer can proceed.
  2. **Validation authorizer gate** (technique world) -- an EXPLICIT
     ``runtime.authorizer`` is required (no implicit allow); only ``approved`` /
     ``not_required`` pass. Missing / malformed / raising verdicts are DENIED.
  3. **Engagement authorization** -- whenever a :class:`PolicyEngine` is configured
     AND ``policy.enforce`` is true, EVERY run is authorized (a missing
     ``engagement_id`` fails closed via the policy's own ``missing_engagement``).
     Policy is bound to the EFFECTIVE execution targets (module inputs + target
     context + credential context + validation config + target-bearing technique
     params), carries a registry-owned risk classification, and the reservation is
     taken immediately before ``submit`` and always released.

A denied gate (or a controlled error) yields a SAFE, secret-free, *incomplete*/
*error* result and nothing executes. :meth:`run` NEVER raises and NEVER returns an
object exposing private products -- the internal secret-bearing ``JobResult`` stays
inside the broker (privileged retrieval only via :meth:`private`), and the whole
lifecycle sits under one outer guard that records any unexpected detail to the
private diagnostic sink and returns a fixed coded result.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import re
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Optional
from urllib.parse import urlsplit
from uuid import uuid4

from purplesploit.core.policy import TARGET_KEYS
from purplesploit.registry.drivers import RegistryDriver
from purplesploit.registry.registry import CapabilityRegistry
from purplesploit.registry.spec import (JobResult, Runtime, CapabilityNotFound,
                                        InputValidationError, ReplayError,
                                        ProviderError, RegistryError,
                                        record_diagnostic)


# Registry-owned risk floor derived from the capability's STATIC posture (HIGH-3):
# a destructive/mutating capability must NOT be rated low by the PolicyEngine's name
# heuristic, so the broker sets action_risk explicitly. Non-mutating caps carry no
# forced risk (None) so the name heuristic still applies as a floor.
_RISK_DESTRUCTIVE = "critical"
_RISK_MUTATING = "high"

# Validation semantic param kinds that name a NETWORK target (authorize them too).
_TARGET_PARAM_KINDS = frozenset({"target_host"})

# Module option names that name the PRIMARY target of a run (for conflict detection).
_PRIMARY_TARGET_KEYS = frozenset({"RHOST", "RHOSTS", "TARGET", "TARGETS", "URL",
                                  "HOST", "ENDPOINT"})

# Techniques whose STATIC ``mutating`` is False but which mutate for some resolved
# variant (e.g. NTLM-RELAY mode=ldap_rbcd, ntlm_relay.py mutating_for). The broker
# gates on static metadata before inputs resolve, so it treats these as
# mutating/destructive for BOTH the confirmation gate and the risk floor. The proper
# long-term fix is conservative STATIC metadata in those executors (engine change);
# this set is the fail-safe until then. Found by scanning executors for a dynamic
# ``mutating_for`` override: only NTLM-RELAY qualifies today.
_VARIANT_MUTATING = frozenset({"NTLM-RELAY"})

# A destination-bearing option/param NAME the broker's classified target set
# (TARGET_KEYS + target_host + folded config fields) does NOT cover. Under ENFORCED
# policy any such input with a live value fails closed (unclassified_target) rather
# than letting the broker authorize only the visible subset. Covers the shipped
# free-form destination names (SHARE-LOOT/SIGNING-RELAY ``hosts``, SIGNING-RELAY
# ``callback_name``/``coerce_victim``, module ``PROXY``/``LISTENER``). Bounded +
# conservative; complete per-capability destination enumeration is a future sprint.
_DEST_SIGNAL = re.compile(
    r"HOSTS|HOSTFILE|HOSTLIST|TARGET_?FILE|LHOST|SRVHOST|SMBHOST|SERVER|ADDR|"
    r"SUBNET|CIDR|RANGE|SPN|PORT|PROXY|LISTENER|CALLBACK|VICTIM|RELAY", re.I)


def _looks_like_destination(value) -> bool:
    """A free-form value that looks like a URL / IP / dotted host (so a ``free``
    param carrying a destination fails closed under enforced policy even when its
    name gives no signal)."""
    s = str(value).strip()
    if not s:
        return False
    if "://" in s:
        return True
    head = s.split("/", 1)[0].split("\\", 1)[0]
    bare = head.rsplit(":", 1)[0] if head.rsplit(":", 1)[-1].isdigit() else head
    try:
        ipaddress.ip_address(bare)
        return True
    except ValueError:
        pass
    return "." in bare and " " not in bare and all(part for part in bare.split("."))

_DETAIL_MAX = 200


def _safe_text(fn, value) -> str:
    """Render ``value`` via ``fn`` (repr/str) without ever letting a raising
    ``__repr__``/``__str__`` escape (HIGH-3)."""
    try:
        return fn(value)
    except Exception:
        return ""


def _safe_repr(exc: BaseException) -> str:
    """Exception-safe repr for the private diagnostic sink (never raises)."""
    text = _safe_text(repr, exc) or _safe_text(str, exc)
    return text or "<unrenderable>"


def _safe_detail(exc: BaseException) -> str:
    """A capped, whitespace-collapsed message, rendered exception-safely. Registry
    input errors are controlled (they name fields/choices, never values)."""
    text = " ".join(_safe_text(str, exc).split())
    return text[:_DETAIL_MAX]


@dataclass(frozen=True)
class PublicJobResult:
    """The PUBLIC-ONLY result :meth:`ExecutionBroker.run` returns (HIGH-4).

    Carries NO ``private`` accessor -- the secret-bearing internal ``JobResult`` is
    kept inside the broker and reachable only via :meth:`ExecutionBroker.private` by
    ``job_id``. Any generic serialization of this object is safe by construction.
    """
    capability_id: str
    surface_kind: str
    status: str
    job_id: str
    result: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"capability_id": self.capability_id, "surface_kind": self.surface_kind,
                "status": self.status, "job_id": self.job_id, "result": self.result}

    @classmethod
    def from_job_result(cls, jr: JobResult) -> "PublicJobResult":
        public = jr.to_dict()          # public-only projection
        return cls(capability_id=public["capability_id"],
                   surface_kind=public["surface_kind"], status=public["status"],
                   job_id=public["job_id"], result=public["result"])


@dataclass(frozen=True)
class BrokerDecision:
    """The outcome of the broker's pre-execution gates (no secret)."""
    allowed: bool
    reason: str = "authorized"         # 'authorized'|'destructive_unconfirmed'|
                                       # 'authorizer_required'|'authorizer_denied'|
                                       # 'target_conflict'|'policy_denied'
    code: str = ""                     # policy-violation code when reason=policy_denied
    reservation: Optional[str] = None
    engagement_id: Optional[str] = None


class _RunState:
    """Per-run scratch so the outer guard/finally can see the bound surface + the
    policy reservation to release, whatever happens."""
    __slots__ = ("surface", "decision")

    def __init__(self) -> None:
        self.surface = ""
        self.decision: Optional[BrokerDecision] = None


class ExecutionBroker:
    """Drive the registry lifecycle for any surface, with the shared gates applied."""

    def __init__(self, registry: CapabilityRegistry, *, policy=None, jobs=None):
        self.registry = registry
        self.driver = RegistryDriver(registry)
        self.policy = policy                       # optional core PolicyEngine
        self._jobs = jobs                          # optional services.ValidationJobs (lazy)
        self._tracked: dict[str, JobResult] = {}   # job_id -> JobResult (private-store owner)
        self._provenance: dict[str, dict[str, Any]] = {}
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
            confirm_destructive: bool = False,
            approval_id: Optional[str] = None) -> PublicJobResult:
        """Gate, then describe->prepare->submit. ALWAYS returns a PUBLIC-only result
        and NEVER raises (HIGH-5): every exception becomes a fixed coded result with
        detail kept private, and any policy reservation is always released."""
        confirmed = confirm_destructive is True          # STRICT (HIGH-2)
        state = _RunState()
        try:
            return self._execute(cap_id, runtime, target_or_finding, credential_ref,
                                 inputs, engagement_id, confirmed, approval_id, state)
        except CapabilityNotFound:
            return self._coded(cap_id, state.surface, "error", "capability_not_found")
        except InputValidationError as exc:
            return self._coded(cap_id, state.surface, "incomplete", "input_invalid",
                               detail=_safe_detail(exc))
        except ReplayError:
            return self._coded(cap_id, state.surface, "error", "already_submitted")
        except ProviderError as exc:
            return self._coded(cap_id, state.surface, "error", exc.code)
        except RegistryError:
            return self._coded(cap_id, state.surface, "error", "registry_error")
        except Exception as exc:                          # HIGH-5: nothing escapes
            record_diagnostic(_safe_repr(exc))            # diagnostic render is safe
            return self._coded(cap_id, state.surface, "error", "run_failed")
        # MEDIUM: shutdown signals (SystemExit / KeyboardInterrupt) are DELIBERATELY
        # allowed to propagate -- they are not provider failures and must stop the
        # process; provider/authorizer code must never raise them. The ``finally``
        # below still releases any policy reservation on that path, so no reservation
        # leaks even when a BaseException propagates.
        finally:
            self._safe_release(state.decision)

    def _execute(self, cap_id, runtime, target_or_finding, credential_ref, inputs,
                 engagement_id, confirmed, approval_id, state) -> PublicJobResult:
        spec = self.registry.describe(cap_id)
        state.surface = spec.surface_kind

        # Gate 1: destructive posture (strict True only).
        if self._is_mutating(spec) and not confirmed:
            return self._denied(spec, BrokerDecision(False, "destructive_unconfirmed"))

        # Gate 2: validation authorizer (technique world; explicit + strict).
        if spec.surface_kind == "technique":
            verdict = self._authorizer_verdict(runtime, spec)
            if verdict != "allowed":
                return self._denied(spec, BrokerDecision(False, verdict))

        # Bind BEFORE policy so the effective targets come from the bound invocation.
        runtime = self._apply_destructive(spec, runtime, confirmed)
        # Install a UNIQUE request on a Runtime copy before prepare.  Module
        # adapters close over this copy, while callers may safely reuse the
        # original Runtime in concurrent broker calls.
        execution_request = self._execution_request(
            spec, engagement_id, credential_ref, inputs, approval_id, (),
        )
        runtime = dataclasses.replace(runtime, execution_request=execution_request)
        prepared = self.registry.prepare(cap_id, runtime, target_or_finding,
                                         credential_ref)

        # Gate 3a: reject a submitted target that conflicts with the authorized
        # target context (authorize-one / run-another), independent of policy.
        if self._target_conflict(spec, prepared, target_or_finding, inputs):
            return self._denied(spec, BrokerDecision(False, "target_conflict"))

        # Gate 3b: engagement authorization over EVERY effective target.
        if (self.policy is not None and getattr(self.policy, "enforce", False)
                and self._unclassified_targets(spec, prepared, inputs)):
            return self._denied(spec, BrokerDecision(False, "unclassified_target"))
        targets = self._effective_targets(
            spec, prepared, runtime, target_or_finding, credential_ref, inputs,
        )
        # This request belongs only to the copied Runtime above.  Complete it
        # after schema binding so policy and execution consume the exact same
        # effective target set.
        execution_request.targets = list(targets)
        execution_request.resolved_targets = list(targets)
        decision = self._authorize_policy(
            spec, engagement_id, execution_request, targets,
        )
        state.decision = decision
        if not decision.allowed:
            return self._denied(spec, decision)

        jr = prepared.submit(inputs)
        self._track(jr, execution_request)
        return PublicJobResult.from_job_result(jr)

    # -- background (existing services job model) ---------------------------
    def submit_background(self, cap_id: str, runtime: Runtime, *,
                          target_or_finding=None, credential_ref=None,
                          inputs: Optional[dict] = None,
                          engagement_id: Optional[str] = None,
                          confirm_destructive: bool = False,
                          approval_id: Optional[str] = None):
        """Run the lifecycle in a background thread via the existing
        :class:`~purplesploit.services.validation_jobs.ValidationJobs` model.

        The job's ``result`` holds the PUBLIC ``PublicJobResult.to_dict()`` once
        terminal. Use for ``execution_mode`` ``background``."""
        jobs = self._ensure_jobs()

        def work(_job):
            return self.run(cap_id, runtime, target_or_finding=target_or_finding,
                            credential_ref=credential_ref, inputs=inputs,
                            engagement_id=engagement_id,
                            confirm_destructive=confirm_destructive,
                            approval_id=approval_id).to_dict()

        return jobs.submit(cap_id, work)

    # -- private-store lifecycle (broker-owned) -----------------------------
    def private(self, job_id: str) -> Any:
        """Privileged retrieval of a tracked job's out-of-band private products."""
        with self._lock:
            result = self._tracked.get(job_id)
        return result.private if result is not None else None

    def provenance(self, job_id: str) -> Optional[dict[str, Any]]:
        """Return the secret-free authorized request context for a tracked job."""
        with self._lock:
            value = self._provenance.get(job_id)
            return dict(value) if value is not None else None

    def release(self, job_id: str) -> None:
        with self._lock:
            result = self._tracked.pop(job_id, None)
            self._provenance.pop(job_id, None)
        if result is not None:
            result.release_private()

    def release_all(self) -> None:
        with self._lock:
            tracked = list(self._tracked.values())
            self._tracked.clear()
            self._provenance.clear()
        for result in tracked:
            result.release_private()

    def tracked_ids(self) -> list[str]:
        with self._lock:
            return list(self._tracked)

    # -- gate helpers -------------------------------------------------------
    @classmethod
    def _is_mutating(cls, spec) -> bool:
        meta = spec.metadata or {}
        if meta.get("destructive") is True or meta.get("mutating") is True:
            return True
        return cls._variant_mutating(spec)              # HIGH-1: dynamic-variant fail-safe

    @staticmethod
    def _variant_mutating(spec) -> bool:
        """True for a technique whose STATIC posture is read-only but which mutates
        for some resolved variant (``_VARIANT_MUTATING``)."""
        cap_id = spec.id or ""
        if not cap_id.startswith("validation/"):
            return False
        return cap_id.split("/", 1)[1] in _VARIANT_MUTATING

    @staticmethod
    def _authorizer_verdict(runtime, spec) -> str:
        """HIGH-1: an EXPLICIT authorizer is required for brokered technique runs;
        only ``approved``/``not_required`` pass; everything else is DENIED."""
        authorizer = getattr(runtime, "authorizer", None)
        if authorizer is None:
            return "authorizer_required"
        try:
            verdict = authorizer.authorize(
                spec.id, {"capability": spec.id, "class": spec.category})
        except Exception:
            return "authorizer_denied"
        # Require an actual str BEFORE the membership check: a forged ``__eq__`` object
        # must not compare equal to a verdict string (HIGH).
        if type(verdict) is str and verdict in ("approved", "not_required"):
            return "allowed"
        return "authorizer_denied"

    def _apply_destructive(self, spec, runtime, confirmed) -> Runtime:
        """Lift ``allow_destructive`` for THIS run only, and only when the operator
        confirmed AND the static posture is actually mutating/destructive (HIGH-2)."""
        if not confirmed or spec.surface_kind != "technique" or not self._is_mutating(spec):
            return runtime
        config = getattr(runtime, "validation_config", None)
        if config is None or getattr(config, "allow_destructive", False):
            return runtime
        try:
            new_config = dataclasses.replace(config, allow_destructive=True)
        except Exception:
            return runtime
        return dataclasses.replace(runtime, validation_config=new_config)

    def _authorize_policy(self, spec, engagement_id,
                          request, targets) -> BrokerDecision:
        # BLOCKER-1: policy is skipped ONLY when explicitly disabled/absent by
        # configuration. When enforcing, EVERY run is authorized -- a missing
        # engagement_id fails closed via the policy's own missing_engagement.
        if self.policy is None or not getattr(self.policy, "enforce", False):
            return BrokerDecision(True, "authorized")
        from purplesploit.core.policy import PolicyViolation
        try:
            result = self.policy.authorize(request, targets=targets, reserve=True)
        except PolicyViolation as exc:
            return BrokerDecision(False, "policy_denied", code=exc.code)
        # HIGH-2: a non-raising return is NOT implicit authorization -- require a
        # well-formed decision with allowed is True; release any reservation a
        # malformed/false decision may have taken.
        if not isinstance(result, dict) or result.get("allowed") is not True:
            reservation = result.get("reservation") if isinstance(result, dict) else None
            if reservation is not None:
                try:
                    self.policy.release(engagement_id, reservation)
                except Exception:
                    pass
            return BrokerDecision(False, "policy_denied", code="malformed_decision")
        return BrokerDecision(True, "authorized",
                              reservation=result.get("reservation"),
                              engagement_id=engagement_id)

    def _execution_request(self, spec, engagement_id, credential_ref, inputs,
                           approval_id, targets):
        from purplesploit.core.execution import ExecutionRequest
        meta = spec.metadata or {}
        module_path = meta.get("module_path") if spec.surface_kind == "module" else spec.id
        options: dict[str, Any] = {}
        for key, value in (inputs or {}).items():
            if str(key).upper() in TARGET_KEYS and value not in (None, ""):
                options[str(key).upper()] = value
        if isinstance(credential_ref, dict):
            if credential_ref.get("domain"):
                options.setdefault("DOMAIN", credential_ref["domain"])
            dcip = credential_ref.get("dc_ip") or credential_ref.get("dcip")
            if dcip:
                options.setdefault("DC_IP", dcip)
        side_effects = []
        if meta.get("destructive") is True:
            side_effects.append("destructive")
        if meta.get("mutating") is True:
            side_effects.append("mutating")
        return ExecutionRequest(
            module_path=str(module_path or spec.id),
            operation_name=meta.get("operation") if spec.surface_kind == "module" else None,
            options=options,
            auth_context=self._auth_context(credential_ref),
            engagement_id=engagement_id,
            targets=list(targets),
            resolved_targets=list(targets),
            action_risk=self._risk(spec),
            side_effects=side_effects,
            approval_id=approval_id,
        )

    @staticmethod
    def _auth_context(credential_ref):
        """Build non-secret execution identity from the selected credential."""
        if not isinstance(credential_ref, dict):
            return None
        from purplesploit.core.execution import AuthContext, generate_account_ref

        username = str(credential_ref.get("username") or "")
        domain = str(credential_ref.get("domain") or "") or None
        declared_scope = credential_ref.get("auth_scope") or credential_ref.get("scope")
        local_host = str(
            credential_ref.get("local_auth_host")
            or credential_ref.get("local_host") or ""
        ) or None
        if username.endswith("$"):
            scope = "machine"
        elif declared_scope == "local" or local_host:
            scope = "local"
        elif domain or declared_scope in {"domain", "service"}:
            scope = "domain"
        else:
            scope = None

        if credential_ref.get("password"):
            method = "password"
        elif credential_ref.get("nt_hash") or credential_ref.get("hash"):
            method = "hash"
        elif (credential_ref.get("aes_key")
              or credential_ref.get("use_kerberos_cache")):
            method = "kerberos"
        elif credential_ref.get("ssh_key") or credential_ref.get("private_key"):
            method = "key"
        else:
            method = None
        account_ref = credential_ref.get("account_ref")
        if not account_ref and username:
            account_ref = generate_account_ref(username, scope, domain, local_host)
        if not any((account_ref, scope, domain, local_host, method)):
            return None
        return AuthContext(
            account_ref=str(account_ref) if account_ref else None,
            scope=scope, domain=domain, local_host=local_host, auth_method=method,
        )

    @classmethod
    def _risk(cls, spec) -> Optional[str]:
        meta = spec.metadata or {}
        if meta.get("destructive") is True:
            return _RISK_DESTRUCTIVE
        if meta.get("mutating") is True or cls._variant_mutating(spec):
            return _RISK_MUTATING      # HIGH-1/HIGH-3: dynamic variant floors at high
        return None                    # name heuristic applies as a floor

    # -- effective targets (BLOCKER-2) --------------------------------------
    def _effective_targets(self, spec, prepared, runtime, target_or_finding,
                           credential_ref, inputs) -> list[str]:
        targets: list[str] = []

        def add(value):
            for item in self._split(value):
                if item:
                    targets.append(item)

        for item in self._context_targets(target_or_finding):
            add(item)
        if isinstance(credential_ref, dict):
            # Include the credential_ref destination OVERRIDES the executor adapter
            # merges onto the config (kdc_host/dns_server) -- _effective_targets would
            # otherwise only see the BASE config and miss an out-of-scope override.
            for key in ("dc_ip", "dcip", "domain", "kdc_host", "dns_server"):
                if credential_ref.get(key):
                    add(credential_ref[key])
        inputs = inputs or {}
        if spec.surface_kind == "module":
            for key, value in inputs.items():
                if str(key).upper() in TARGET_KEYS and value not in (None, ""):
                    add(value)
            for param in prepared.schema():
                if param.name.upper() in TARGET_KEYS and param.default not in (None, ""):
                    add(param.default)
        else:
            config = getattr(runtime, "validation_config", None)
            # BLOCKER-2: the ValidationConfig destination surface -- dc_ip + domain
            # plus the DNSHARDEN/auth hosts and every extra target -- is authorized,
            # not just dc_ip/domain.
            for attr in ("dc_ip", "domain", "kdc_host", "dns_server",
                         "service_auth_host", "local_auth_host"):
                value = getattr(config, attr, None)
                if value:
                    add(value)
            for item in (getattr(config, "extra_targets", None) or []):
                add(item)
            for param in prepared.schema():
                if param.kind in _TARGET_PARAM_KINDS:
                    value = inputs.get(param.name)
                    if value in (None, ""):
                        value = param.default
                    if value not in (None, ""):
                        add(value)
        return list(dict.fromkeys(str(t) for t in targets if t))

    def _unclassified_targets(self, spec, prepared, inputs) -> bool:
        """True when a target-bearing input/param carries a live value the broker
        cannot fold into the authorized target set (BLOCKER-2(b), enforced mode only).

        Module world: a submitted input or bound param whose NAME signals a
        destination (``_DEST_SIGNAL``) but is NOT a classified ``TARGET_KEYS`` key
        (free-form host lists, target files, SPNs, PORTS, ...). Technique world: the
        config destination fields are folded into the effective set, so only a
        destination-bearing ``spn``/``share`` param remains unclassifiable."""
        inputs = inputs or {}
        if spec.surface_kind == "module":
            effective: dict[str, Any] = {}
            for param in prepared.schema():
                effective[param.name] = param.default
            effective.update(inputs)
            for name, value in effective.items():
                up = str(name).upper()
                if up in TARGET_KEYS:
                    continue
                if value in (None, ""):
                    continue
                if _DEST_SIGNAL.search(up):
                    return True
            return False
        # Technique world: ``target_host`` params are classified (folded into the
        # effective set). Any OTHER param with a live value that carries a destination
        # fails closed: spn/share by kind; a name that signals a destination; or a
        # ``free`` param whose value looks host/URL/IP-like (SHARE-LOOT/SIGNING-RELAY
        # ``hosts``/``callback_name``/``coerce_victim``, etc.).
        for param in prepared.schema():
            if param.kind == "target_host":
                continue
            # Scalar control knobs can contain words such as ``host`` or
            # ``deadline`` (fleet ``per_host_deadline`` / ``host_budget`` /
            # ``drilldown_hosts``) without naming a destination. Real network
            # ports use the distinct canonical ``port`` kind.
            if param.kind in {"int", "bool"} or param.choices is not None:
                continue
            value = inputs.get(param.name)
            if value in (None, ""):
                value = param.default
            if value in (None, ""):
                continue
            if param.kind in ("spn", "share"):
                return True
            if _DEST_SIGNAL.search(str(param.name).upper()):
                return True
            if param.kind == "free" and any(
                    _looks_like_destination(v) for v in self._split(value)):
                return True
        return False

    def _target_conflict(self, spec, prepared, target_or_finding, inputs) -> bool:
        """True when a submitted PRIMARY target disagrees with the authorized target
        context (both present, disjoint host sets) -- authorize-one / run-another."""
        inputs = inputs or {}
        context = {self._host_of(t) for t in self._context_targets(target_or_finding)}
        context.discard("")
        if not context:
            return False
        submitted: set[str] = set()
        if spec.surface_kind == "module":
            for key, value in inputs.items():
                if str(key).upper() in _PRIMARY_TARGET_KEYS and value not in (None, ""):
                    submitted.update(self._host_of(v) for v in self._split(value))
        else:
            # Validation techniques can legitimately carry several network
            # destinations (for example an ADCS CA plus a separate DC used for
            # certificate authentication).  Only the technique's declared
            # primary target is an alias of ``target_or_finding``; secondary
            # target_host parameters are still included in policy authorization
            # by ``_effective_targets`` below, but must not be mistaken for an
            # authorize-one/run-another conflict.
            from purplesploit.validation.inputs import TARGET_PARAM
            technique = (spec.metadata or {}).get("technique")
            primary_param = TARGET_PARAM.get(technique)
            for param in prepared.schema():
                if param.kind in _TARGET_PARAM_KINDS and param.name == primary_param:
                    value = inputs.get(param.name)
                    if value not in (None, ""):
                        submitted.add(self._host_of(value))
        submitted.discard("")
        if not submitted:
            return False
        # Reject if ANY submitted destination is outside the bound context (not only
        # when wholly disjoint) -- {in_scope, out_of_scope} must still be rejected.
        return bool(submitted - context)

    @staticmethod
    def _context_targets(target_or_finding) -> list[str]:
        out: list[str] = []
        tof = target_or_finding
        if isinstance(tof, dict):
            for key in ("ip", "url", "host", "target", "name", "hosts", "targets",
                        "cidr", "cidrs", "vlan", "vlans"):
                value = tof.get(key)
                if isinstance(value, (list, tuple, set)):
                    out.extend(str(item) for item in value if item not in (None, ""))
                elif value not in (None, ""):
                    out.append(str(value))
        elif isinstance(tof, str) and tof.strip():
            out.append(tof.strip())
        host = getattr(tof, "host", None)
        if host:
            out.append(str(host))
        return out

    @staticmethod
    def _split(value) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [str(x) for x in value if x not in (None, "")]
        return [item for item in re.split(r"[\s,]+", str(value)) if item]

    @staticmethod
    def _host_of(value) -> str:
        s = str(value).strip().lower().rstrip(".")
        if "://" in s:
            try:
                return urlsplit(s).hostname or s
            except ValueError:
                return s
        head, sep, tail = s.partition(":")
        if sep and tail.isdigit():
            return head
        return s

    # -- result builders (PUBLIC-only, secret-free) -------------------------
    def _denied(self, spec, decision: BrokerDecision) -> PublicJobResult:
        result = {"capability_id": spec.id, "status": "incomplete",
                  "allowed": False, "reason": decision.reason}
        if decision.code:
            result["code"] = decision.code
        return PublicJobResult(spec.id, spec.surface_kind, "incomplete",
                               uuid4().hex, result)

    def _coded(self, cap_id: str, surface_kind: str, status: str,
               error_code: str, detail: Optional[str] = None) -> PublicJobResult:
        result = {"capability_id": cap_id, "status": status, "error_code": error_code}
        if detail:
            result["detail"] = detail
        return PublicJobResult(cap_id, surface_kind or "", status, uuid4().hex, result)

    # -- helpers ------------------------------------------------------------
    def _track(self, result: JobResult, request) -> None:
        auth_context = request.auth_context.to_dict() if request.auth_context else None
        provenance = {
            "request_id": request.request_id,
            "correlation_id": request.correlation_id,
            "module_path": request.module_path,
            "operation_name": request.operation_name,
            "engagement_id": request.engagement_id,
            "approval_id": request.approval_id,
            "targets": list(request.targets),
            "resolved_targets": list(request.resolved_targets),
            "action_risk": request.action_risk,
            "side_effects": list(request.side_effects),
            "auth_context": auth_context,
        }
        with self._lock:
            self._tracked[result.job_id] = result
            self._provenance[result.job_id] = provenance

    def _safe_release(self, decision: Optional[BrokerDecision]) -> None:
        if (decision is None or decision.reservation is None or self.policy is None):
            return
        try:
            self.policy.release(decision.engagement_id, decision.reservation)
        except Exception:                                 # cleanup must never raise
            pass

    def _ensure_jobs(self):
        if self._jobs is None:
            from purplesploit.services.validation_jobs import ValidationJobs
            self._jobs = ValidationJobs()
        return self._jobs
