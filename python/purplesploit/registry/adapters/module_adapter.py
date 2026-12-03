"""Adapt a module-framework ``BaseModule`` into a registry capability.

The adapter ADAPTS -- it never rewrites module logic. ``submit`` routes to the
framework's ``run_module`` / ``run_operation`` (the same pipeline the console
uses). Two boundaries the plan fixed (REVIEW ROUND 2) live here:

* **Typed PUBLIC projection (HIGH-2).** ``BaseModule.run`` returns an arbitrary
  dict and external modules return raw stdout/stderr; the framework redactor
  only knows sensitive field NAMES + known input values, so a NEW secret printed
  to ordinary stdout would otherwise stay public. The adapter emits a fixed,
  typed projection (``_project_module_result``) that EXCLUDES every raw stream /
  parsed payload / observation body; those stay on ``JobResult._private`` by
  reference. The one free-text field kept, ``error``, is framework-generated and
  is additionally scrubbed of the invocation's known secret values.

* **Per-invocation session isolation (HIGH-3).** ``Framework`` owns one mutable
  ``Session`` and every run auto-populates target/credential from it.
  ``prepare`` yields a per-invocation Framework VIEW (``_make_framework_view``)
  with its OWN fresh ``Session`` carrying only this invocation's target +
  credential -- the shared global selection is never mutated, so two concurrent
  submits with distinct target/credential refs cannot cross-contaminate.
"""
from __future__ import annotations

import copy
from threading import RLock
from typing import Any, Optional

from ..schema import from_module_option, is_secret_name
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, RegistryError)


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


def _secret_values(credential: Optional[dict], provided: dict) -> list[str]:
    """Concrete secret strings for this invocation (credential + secret inputs)."""
    out: list[str] = []
    if credential:
        for key in ("password", "hash", "nt_hash", "aes_key"):
            val = credential.get(key)
            if val:
                out.append(str(val))
    for name, value in provided.items():
        if value and is_secret_name(name):
            out.append(str(value))
    return [s for s in out if s]


def _scrub(text: Optional[str], secrets: list[str]) -> Optional[str]:
    if not text or not secrets:
        return text
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[redacted]")
    return out


def _project_module_result(cap_id: str, result: dict,
                           secrets: list[str]) -> dict:
    """Fixed, typed PUBLIC projection of a module run (the leak boundary).

    Raw streams and parsed payloads are deliberately absent. ``error`` is the
    only free-text field; it is framework-generated and scrubbed of known
    secrets. Observations are reported by COUNT only; their bodies stay private.
    """
    execution = result.get("execution") or {}
    observations = result.get("observations") or []
    return {
        "capability_id": cap_id,
        "success": bool(result.get("success", False)),
        "outcome": execution.get("outcome"),
        "exit_code": execution.get("exit_code"),
        "tool": execution.get("tool"),
        "command": list(execution.get("argv_display") or []),  # already redacted
        "error": _scrub(result.get("error") or execution.get("error"), secrets),
        "observation_count": len(observations) if isinstance(observations, list) else 0,
        "artifact_refs": list(execution.get("artifacts") or []),  # paths, not content
        "started_at": execution.get("started_at"),
        "finished_at": execution.get("finished_at"),
    }


_MODULE_STATUS = {
    "success": "success",
    "running": "running",
    "cancelled": "failed",
    "timed_out": "failed",
    "failed": "failed",
    "error": "error",
    "rejected": "failed",
}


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

        bound = [from_module_option(name, option)
                 for name, option in module.options.items()]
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
            return self._run(view, module, spec, provided, credential)

        return PreparedCapability(spec, bound, execute, cred_requirements=cred_reqs)

    # -- submit body ---------------------------------------------------------
    def _run(self, view, module, spec: CapabilitySpec, provided: dict,
             credential: Optional[dict]) -> JobResult:
        from purplesploit.core.execution import ExecutionRequest

        upper = {str(k).upper(): v for k, v in provided.items() if v is not None}
        for key, value in upper.items():
            module.set_option(key, value)
        # Lock operator-supplied options so context auto-population (from the
        # per-invocation session) cannot overwrite an explicit value.
        module.options_locked = set(upper)
        module.execution_request = ExecutionRequest(
            module_path=self._path, options=upper, options_locked=set(upper),
            operation_name=self._operation, stdin="none",
        )
        secrets = _secret_values(credential, provided)
        try:
            if self._operation:
                operation = view.find_operation(module, self._operation)
                if operation is None:
                    return JobResult(self.id, "module", "failed",
                                     public={"capability_id": self.id, "success": False,
                                             "outcome": "rejected",
                                             "error": f"operation not found: {self._operation}"},
                                     _private=None)
                if operation.get("interactive"):
                    return JobResult(self.id, "module", "failed",
                                     public={"capability_id": self.id, "success": False,
                                             "outcome": "rejected",
                                             "error": "operation requires interactive stdin; "
                                                      "supply configured params instead"},
                                     _private=None)
                result = view.run_operation(module, operation, _register_background=False)
            else:
                result = view.run_module(module, _register_background=False)
        except Exception as exc:  # defensive: a module crash becomes a clean envelope
            return JobResult(self.id, "module", "error",
                             public={"capability_id": self.id, "success": False,
                                     "outcome": "error",
                                     "error": _scrub(str(exc), secrets)},
                             _private={"exception": exc})
        public = _project_module_result(self.id, result, secrets)
        status = _MODULE_STATUS.get(str(public.get("outcome")),
                                    "success" if public["success"] else "failed")
        return JobResult(self.id, "module", status, public=public, _private=result)
