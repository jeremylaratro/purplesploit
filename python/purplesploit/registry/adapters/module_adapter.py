"""Adapt a module-framework ``BaseModule`` into a registry capability.

The adapter ADAPTS -- it never rewrites module logic. ``submit`` routes to the
framework's ``run_module`` / ``run_operation`` (the same pipeline the console
uses). Two boundaries the plan fixed (REVIEW ROUND 2) live here:

* **Typed PUBLIC projection (BLOCKER-2).** A module controls its own result
  VALUES (``BaseModule.run`` returns an arbitrary dict; external modules fill
  ``execution.argv_display``/``tool``/artifacts and the framework copies a
  module-provided ``error``). Allowlisting KEYS is not enough. The public
  projection (``_project_module_result``) exposes ONLY fixed enums/numbers,
  validated timestamps, and an OPAQUE error code; every module-provided string
  (error, exception text, argv, tool, artifact paths, stdout/stderr/output/data,
  observation bodies) stays PRIVATE, out-of-band in the job's private store.

* **Per-invocation session isolation.** ``Framework`` owns one mutable
  ``Session`` and every run auto-populates target/credential from it.
  ``prepare`` yields a per-invocation Framework VIEW (``_make_framework_view``)
  with its OWN fresh ``Session`` carrying only this invocation's target +
  credential -- the shared global selection is never mutated, so two concurrent
  submits with distinct target/credential refs cannot cross-contaminate.
"""
from __future__ import annotations

import copy
from dataclasses import replace
from threading import RLock
from typing import Any, Optional

from ..schema import from_module_option
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, RegistryError, make_job_result)


# Public projection allowlist: ONLY these keys from a completed module result are
# surfaced. Everything else (stdout/stderr/output/data/raw_result/parsed/
# observations body/message/note) is private.
def _make_framework_view(framework, target: Optional[dict],
                         credential: Optional[dict]):
    """A shallow Framework copy with an isolated Session (never mutates global).

    Shares the read-mostly handles (``database``, ``modules``, ``plugin_manager``)
    but gets its own ``session``, background-job registry, record lock, and log
    buffer, so a run against the view leaves the real framework's selection,
    jobs, and logs untouched.
    """
    view = copy.copy(framework)
    from purplesploit.core.session import Session
    view.session = Session()
    view._background_jobs = {}
    view._execution_record_lock = RLock()
    view.log_messages = []
    if target:
        tgt = dict(target)
        tgt.setdefault("type", "web" if tgt.get("url") else "network")
        view.session.targets.add(tgt)
        view.session.targets.set_current(
            str(tgt.get("ip") or tgt.get("url") or tgt.get("name") or "0"))
    if credential:
        cred = dict(credential)
        if view.session.credentials.add(cred):
            view.session.credentials.set_current(
                str(cred.get("username") or cred.get("name") or "0"))
    return view


# BLOCKER-2: a module controls its own result VALUES (BaseModule.run returns an
# arbitrary dict; ExternalToolModule fills execution.argv_display/tool/artifacts
# and the framework copies a module-provided `error`). Allowlisting KEYS is not
# enough -- a NEW recovered secret in any of those strings would leak. The public
# projection therefore exposes ONLY fixed enums / numbers / validated timestamps
# and an OPAQUE error CODE. Every module-provided string (error, argv_display,
# tool, artifact paths, stdout/stderr/output/data, observation bodies, exception
# text) stays PRIVATE.
_ALLOWED_OUTCOMES = frozenset({
    "success", "failed", "timed_out", "cancelled", "running", "rejected", "error",
})
_ERROR_CODE_BY_OUTCOME = {
    "failed": "module_failed", "timed_out": "module_timeout",
    "cancelled": "module_cancelled", "rejected": "module_rejected",
    "error": "module_error", "unknown": "module_error",
}
_MODULE_STATUS = {
    "success": "success", "running": "running", "cancelled": "failed",
    "timed_out": "failed", "failed": "failed", "error": "error",
    "rejected": "failed", "unknown": "failed",
}


def _iso_or_none(value: Any) -> Optional[str]:
    """Return ``value`` only if it is a valid ISO-8601 timestamp, else ``None``.

    Prevents a module injecting a secret as a fake ``started_at``/``finished_at``.
    """
    if not isinstance(value, str):
        return None
    from datetime import datetime
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def _project_module_result(cap_id: str, result: dict) -> dict:
    """Fixed, typed PUBLIC projection of a module run (the leak boundary).

    No module-controlled string is surfaced: outcome is validated against a fixed
    enum, exit_code is coerced to int-or-None, the error is an OPAQUE code, and
    timestamps are validated. The full raw result (with all strings) stays private.
    """
    execution = result.get("execution") if isinstance(result.get("execution"), dict) else {}
    raw_outcome = execution.get("outcome")
    outcome = raw_outcome if raw_outcome in _ALLOWED_OUTCOMES else "unknown"
    success = bool(result.get("success", False))
    raw_exit = execution.get("exit_code")
    exit_code = raw_exit if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
    observations = result.get("observations")
    obs_count = len(observations) if isinstance(observations, list) else 0
    return {
        "capability_id": cap_id,
        "success": success,
        "outcome": outcome,                 # fixed enum (else 'unknown')
        "exit_code": exit_code,             # int or None
        "observation_count": obs_count,     # number only; bodies are private
        "error_code": None if success else _ERROR_CODE_BY_OUTCOME.get(outcome, "module_error"),
        "started_at": _iso_or_none(execution.get("started_at")),
        "finished_at": _iso_or_none(execution.get("finished_at")),
    }


def _error_envelope(cap_id: str, outcome: str, error_code: str) -> dict:
    return {"capability_id": cap_id, "success": False, "outcome": outcome,
            "exit_code": None, "observation_count": 0, "error_code": error_code,
            "started_at": None, "finished_at": None}


# Target context -> module option names (mirrors BaseModule.auto_set_from_context).
_CRED_OPTION_MAP = {"username": "USERNAME", "password": "PASSWORD",
                    "domain": "DOMAIN", "dcip": "DCIP", "dns": "DNS", "hash": "HASH"}


def _prebound_context(module, target: Optional[dict],
                      credential: Optional[dict]) -> dict:
    """What auto_set_from_context WOULD populate from this invocation's context.

    Used to satisfy required-field validation (HIGH-1) and to drive the public
    'resolved' indicator -- never to publish a value.
    """
    options = getattr(module, "options", {})
    pre: dict[str, Any] = {}
    if target:
        value = target.get("ip") or target.get("url")
        if target.get("ip") and "RHOST" in options:
            pre["RHOST"] = target["ip"]
        if target.get("url") and "URL" in options:
            pre["URL"] = target["url"]
        if value and "TARGET" in options:
            pre["TARGET"] = value
    if credential:
        for cred_key, option_key in _CRED_OPTION_MAP.items():
            if credential.get(cred_key) and option_key in options:
                pre[option_key] = credential[cred_key]
    return pre


class ModuleCapabilityAdapter(CapabilityProvider):
    """Wrap one registered module path as a registry capability."""

    def __init__(self, module_path: str, module_class: type,
                 name: str = "", category: str = "", description: str = "",
                 operation: Optional[str] = None):
        self._path = str(module_path)
        self._cls = module_class
        self._name = name or self._path
        self._category = category or "module"
        self._description = description
        self._operation = operation

    @property
    def id(self) -> str:
        base = f"module/{self._path}"
        return f"{base}#{self._operation}" if self._operation else base

    # -- describe (static / coarse) -----------------------------------------
    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id,
            name=self._name,
            category=self._category,
            surface_kind="module",
            execution_mode="sync",          # refined (interactive ops) at prepare time
            description=self._description,
            cred_requirements=(),           # precise set known only once bound
            coarse_params=(),               # options materialize only after construction
            metadata={
                "module_path": self._path,
                "read_only": False,         # module posture is not statically known
                "mutating": None,
                "destructive": None,
            },
        )

    # -- prepare (bind live Framework view) ---------------------------------
    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        framework = runtime.framework
        if framework is None:
            raise RegistryError(f"{self.id}: module capabilities need runtime.framework")
        target = target_or_finding if isinstance(target_or_finding, dict) else None
        credential = credential_ref if isinstance(credential_ref, dict) else None
        view = _make_framework_view(framework, target, credential)
        module = self._cls(view)
        module.module_path = self._path

        # HIGH-1: values auto-populated from the invocation context satisfy
        # required fields and drive the public 'resolved' indicator. Non-secret
        # context values (RHOST/USERNAME/DOMAIN...) are shown as the public
        # default; secret ones (PASSWORD/HASH) are NEVER published (schema forces
        # the default to None) -- only `resolved=True` is exposed.
        prebound = _prebound_context(module, target, credential)
        bound = []
        for name, option in module.options.items():
            spec = from_module_option(name, option)
            if name in prebound:
                public_default = None if spec.secret else prebound[name]
                spec = replace(spec, default=public_default, resolved=True)
            bound.append(spec)
        cred_reqs = tuple(
            name for name in ("USERNAME", "PASSWORD", "HASH", "DOMAIN")
            if name in module.options)

        # Refine execution mode: an operation that calls input() is interactive.
        exec_mode = "sync"
        operations = []
        try:
            operations = module.get_operation_manifest()
            if any(op.get("interactive") for op in operations):
                exec_mode = "interactive_tty"
        except Exception:
            operations = []

        spec = CapabilitySpec(
            id=self.id, name=self._name, category=self._category,
            surface_kind="module", execution_mode=exec_mode,
            description=self._description, cred_requirements=cred_reqs,
            coarse_params=tuple(bound),
            metadata={"module_path": self._path,
                      "operations": [op.get("id") for op in operations],
                      "read_only": False, "mutating": None, "destructive": None},
        )

        def execute(provided: dict) -> JobResult:
            return self._run(view, module, provided, prebound)

        return PreparedCapability(spec, bound, execute, cred_requirements=cred_reqs,
                                  prebound=prebound)

    # -- submit body ---------------------------------------------------------
    def _run(self, view, module, provided: dict, prebound: dict) -> JobResult:
        from purplesploit.core.execution import ExecutionRequest

        upper = {str(k).upper(): v for k, v in provided.items() if v is not None}
        # HIGH-3 precedence: submitted input > invocation target/credential >
        # persisted default. Construction already loaded persisted defaults into
        # the option VALUES; apply the invocation prebindings now (overwriting a
        # persisted value), so a persisted RHOST/PASSWORD/HASH cannot beat the
        # invocation-supplied target/credential. Submitted inputs win over both.
        applied_context = {}
        for name, value in prebound.items():
            key = str(name).upper()
            if key not in upper and key in module.options:
                module.set_option(key, value)
                applied_context[key] = value
        for key, value in upper.items():
            module.set_option(key, value)
        # Lock operator-supplied + invocation-context options so context
        # auto-population cannot overwrite an explicit value.
        module.options_locked = set(upper) | set(applied_context)
        module.execution_request = ExecutionRequest(
            module_path=self._path, options=upper, options_locked=set(upper),
            operation_name=self._operation, stdin="none",
        )
        try:
            if self._operation:
                operation = view.find_operation(module, self._operation)
                if operation is None:
                    return make_job_result(
                        self.id, "module", "failed",
                        public=_error_envelope(self.id, "rejected", "operation_not_found"))
                if operation.get("interactive"):
                    return make_job_result(
                        self.id, "module", "failed",
                        public=_error_envelope(self.id, "rejected", "interactive_unsupported"))
                result = view.run_operation(module, operation, _register_background=False)
            else:
                result = view.run_module(module, _register_background=False)
        except Exception as exc:  # defensive: a module crash becomes a clean envelope.
            # Exception TEXT is private (BLOCKER-2); the public envelope is an
            # opaque code only.
            return make_job_result(
                self.id, "module", "error",
                public=_error_envelope(self.id, "error", "module_exception"),
                private={"exception": repr(exc)})
        public = _project_module_result(self.id, result)
        status = _MODULE_STATUS.get(str(public.get("outcome")),
                                    "success" if public["success"] else "failed")
        return make_job_result(self.id, "module", status, public=public, private=result)
