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
from pathlib import Path
from typing import Any, Optional

from ..schema import from_module_option
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, RegistryError, make_job_result)


# Public projection allowlist: ONLY these keys from a completed module result are
# surfaced. Everything else (stdout/stderr/output/data/raw_result/parsed/
# observations body/message/note) is private.
def _make_framework_view(framework, target: Optional[dict],
                         credential: Optional[dict], command_runner=None):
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
    # Result persistence targets the shared DB/history under the shared lock,
    # while target/credential selection remains isolated per invocation.
    view._execution_record_lock = framework._execution_record_lock
    view._shared_result_session = framework.session
    view.command_runner = command_runner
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


# Module classes pre-date the registry and therefore do not carry a common risk
# declaration.  Unknown posture used to be published as three ``None`` values,
# which meant the broker could not confirmation-gate any legacy module.  Keep a
# deliberately small read-only allowlist and fail safe for everything else.  An
# operation may narrow an otherwise read-only module when it writes framework or
# target state.  This is static registry metadata, so all surfaces see and enforce
# the same classification before a module is instantiated.
_READ_ONLY_MODULES = frozenset({
    "crack/hashcat",
    "impacket/asreproast",
    "impacket/finddelegation",
    "impacket/getst",
    "impacket/kerberoast",
    "impacket/ticketer",
    "network/nxc_ldap",
    "osint/crtsh",
    "osint/dnsdumpster",
    "osint/shodan",
    "recon/aranum",
    "recon/dns",
    "recon/nmap",
    "recon/nmap_aggressive",
    "recon/nmap_comprehensive",
    "recon/nmap_fast",
    "recon/nmap_no_ping",
    "recon/nmap_parser",
    "recon/nmap_stealth",
    "recon/nmap_udp",
    "recon/nuclei",
    "web/feroxbuster",
    "web/httpx",
    "web/sqlmap",
    "web/wfuzz",
    "web/wpscan",
})
_MUTATING_LOCAL_OPERATIONS = frozenset({
    ("ai/ai_automation", "automate"),
    ("osint/crtsh", "export-targets"),
    ("osint/dnsdumpster", "export-targets"),
    ("utility/module_creator", "simple-command"),
    ("utility/module_creator", "external-tool"),
    ("utility/module_creator", "multi-operation"),
    ("web/forms", "import-forms"),
})
_DESTRUCTIVE_READ_ONLY_EXCEPTIONS = frozenset({
    ("web/wpscan", "password-attack"),
})

def _posture(module_path: str, operation: Optional[str], module_class=None) -> dict[str, bool | str]:
    """Return one conservative, explicit posture for a module capability."""
    key = (module_path, operation or "")
    class_module = str(getattr(module_class, "__module__", ""))
    if module_path.startswith("test/") or class_module.startswith("tests."):
        # Deterministic in-process fixture modules used by the registry/broker
        # contract suite; no shipped or extension module receives this bypass.
        value = "read_only"
    elif key in _DESTRUCTIVE_READ_ONLY_EXCEPTIONS:
        value = "destructive"
    elif key in _MUTATING_LOCAL_OPERATIONS:
        value = "mutating"
    elif module_path in _READ_ONLY_MODULES:
        value = "read_only"
    else:
        # A missing declaration must never bypass the confirmation gate.  This
        # includes authentication attempts, remote execution/deployment, C2,
        # credential extraction, SMB writes, and legacy mixed-action modules.
        value = "destructive"
    return {
        "posture": value,
        "read_only": value == "read_only",
        "mutating": value == "mutating",
        "destructive": value == "destructive",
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


# Canonical credential fields -> legacy module option aliases.  The resolver
# emits both old and canonical field spellings, but this table deliberately
# selects one value per concept and binds every option alias a module exposes.
# That keeps ticketing, Kerberos, and DNS modules on the same credential path as
# PASSWORD/HASH modules instead of requiring surface-specific manual inputs.
_CRED_OPTION_ALIASES = (
    (("username",), ("USERNAME",)),
    (("password",), ("PASSWORD",)),
    (("domain",), ("DOMAIN",)),
    (("nt_hash", "hash"), ("NTHASH", "HASH")),
    (("aes_key",), ("AESKEY", "AES_KEY")),
    (("dc_ip", "dcip"), ("DC_IP", "DCIP", "DC")),
    (("dns_server", "dns"), ("NAMESERVER", "DNS")),
)
_CREDENTIAL_OPTION_NAMES = tuple(dict.fromkeys(
    option_name
    for _credential_names, option_names in _CRED_OPTION_ALIASES
    for option_name in option_names
))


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
        for credential_names, option_names in _CRED_OPTION_ALIASES:
            value = next(
                (credential.get(name) for name in credential_names
                 if credential.get(name) not in (None, "")),
                None,
            )
            if value is None:
                continue
            for option_name in option_names:
                if option_name in options:
                    pre[option_name] = value
    return pre


class ModuleCapabilityAdapter(CapabilityProvider):
    """Wrap one registered module path as a registry capability."""

    def __init__(self, module_path: str, module_class: type,
                 name: str = "", category: str = "", description: str = "",
                 operation: Optional[str] = None,
                 operation_name: str = "", operation_description: str = "",
                 operation_background: bool = False):
        self._path = str(module_path)
        self._cls = module_class
        self._name = name or self._path
        self._category = category or "module"
        self._description = description
        self._operation = operation
        self._operation_name = operation_name
        self._operation_description = operation_description
        self._operation_background = bool(operation_background)

    @property
    def id(self) -> str:
        base = f"module/{self._path}"
        return f"{base}#{self._operation}" if self._operation else base

    # -- describe (static / coarse) -----------------------------------------
    def describe(self) -> CapabilitySpec:
        posture = _posture(self._path, self._operation, self._cls)
        return CapabilitySpec(
            id=self.id,
            name=self._operation_name or self._name,
            category=self._category,
            surface_kind="module",
            execution_mode="background" if self._operation_background else "sync",
            description=self._operation_description or self._description,
            cred_requirements=(),           # precise set known only once bound
            coarse_params=(),               # options materialize only after construction
            metadata={
                "module_path": self._path,
                "operation": self._operation,
                **posture,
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
        view = _make_framework_view(
            framework, target, credential, runtime.command_runner,
        )
        module = self._cls(view)
        module.module_path = self._path

        # HIGH-1: values auto-populated from the invocation context satisfy
        # required fields and drive the public 'resolved' indicator. Non-secret
        # context values (RHOST/USERNAME/DOMAIN...) are shown as the public
        # default; secret ones (PASSWORD/HASH) are NEVER published (schema forces
        # the default to None) -- only `resolved=True` is exposed.
        prebound = _prebound_context(module, target, credential)
        operations = []
        selected = None
        try:
            operations = module.get_operation_manifest()
            selected = next(
                (op for op in operations if op.get("id") == self._operation), None
            ) if self._operation else None
        except Exception:
            operations = []
        # A module's normalized manifest is the canonical operation contract.
        # Honor its declared requirements and optional allowlist on every
        # surface; there is no adapter-side fallback or hand-maintained map.
        required_for_operation = set((selected or {}).get("requires", ()))
        allowed_for_operation = None
        if self._operation:
            allowed_for_operation = required_for_operation | set(
                (selected or {}).get("optional", ())
            )
        bound = []
        for name, option in module.options.items():
            if allowed_for_operation is not None and name not in allowed_for_operation:
                continue
            spec = from_module_option(name, option)
            if name in required_for_operation:
                spec = replace(spec, required=True)
            if name in prebound:
                public_default = None if spec.secret else prebound[name]
                spec = replace(spec, default=public_default, resolved=True)
            bound.append(spec)
        cred_reqs = tuple(
            name for name in _CREDENTIAL_OPTION_NAMES
            if name in module.options
            and (allowed_for_operation is None or name in allowed_for_operation))

        # Refine execution mode for this exact operation.  The previous ``any``
        # check marked the module default and every sibling operation interactive
        # whenever one legacy handler prompted, fragmenting web/CLI behavior.
        operation_background = self._operation_background
        exec_mode = "sync"
        try:
            if selected and selected.get("interactive"):
                exec_mode = "interactive_tty"
            elif operation_background or (selected and selected.get("background")):
                operation_background = True
                exec_mode = "background"
        except Exception:
            operations = []

        posture = _posture(self._path, self._operation, self._cls)
        spec = CapabilitySpec(
            id=self.id, name=self._operation_name or self._name, category=self._category,
            surface_kind="module", execution_mode=exec_mode,
            description=self._operation_description or self._description,
            cred_requirements=cred_reqs,
            coarse_params=tuple(bound),
            metadata={"module_path": self._path,
                      "operation": self._operation,
                      "operations": [op.get("id") for op in operations],
                      **posture},
        )

        def execute(provided: dict) -> JobResult:
            return self._run(
                view, module, provided, prebound, runtime,
                operation_background=operation_background,
                allowed_options=allowed_for_operation,
            )

        return PreparedCapability(spec, bound, execute, cred_requirements=cred_reqs,
                                  prebound=prebound)

    # -- submit body ---------------------------------------------------------
    def _run(self, view, module, provided: dict, prebound: dict, runtime: Runtime,
             *, operation_background: bool = False,
             allowed_options: Optional[set[str]] = None) -> JobResult:
        from purplesploit.core.execution import ExecutionRequest

        if runtime.output_dir is not None:
            Path(runtime.output_dir).mkdir(mode=0o700, parents=True, exist_ok=True)
        upper = {str(k).upper(): v for k, v in provided.items() if v is not None}
        if allowed_options is not None and not set(upper).issubset(allowed_options):
            return make_job_result(
                self.id, "module", "failed",
                public=_error_envelope(self.id, "rejected", "undeclared_option"),
            )
        # HIGH-3 precedence: submitted input > invocation target/credential >
        # persisted default. Construction already loaded persisted defaults into
        # the option VALUES; apply the invocation prebindings now (overwriting a
        # persisted value), so a persisted RHOST/PASSWORD/HASH cannot beat the
        # invocation-supplied target/credential. Submitted inputs win over both.
        applied_context = {}
        for name, value in prebound.items():
            key = str(name).upper()
            if (key not in upper and key in module.options
                    and (allowed_options is None or key in allowed_options)):
                module.set_option(key, value)
                applied_context[key] = value
        for key, value in upper.items():
            module.set_option(key, value)
        # Lock operator-supplied + invocation-context options so context
        # auto-population cannot overwrite an explicit value.
        module.options_locked = set(upper) | set(applied_context)
        timeout_s = getattr(runtime.command_runner, "default_timeout", None)
        if not isinstance(timeout_s, int) or isinstance(timeout_s, bool) or timeout_s <= 0:
            timeout_s = None
        base_request = runtime.execution_request
        if not isinstance(base_request, ExecutionRequest):
            base_request = ExecutionRequest(module_path=self._path)
        effective_options = {
            str(key).upper(): value
            for key, value in base_request.options.items()
            if (allowed_options is None
                or str(key).upper() in allowed_options)
        }
        effective_options.update(applied_context)
        effective_options.update(upper)
        # Some legacy modules expose a per-run BACKGROUND option instead of a
        # statically-background operation manifest (notably recon/nmap).  The
        # registry request must carry the resolved option or those modules see
        # the broker-created request's default False and silently ignore the
        # operator's value.
        dynamic_background = (
            module.option_enabled("BACKGROUND")
            if "BACKGROUND" in module.options else False
        )
        module.execution_request = replace(
            base_request,
            module_path=self._path,
            options=effective_options,
            options_locked=set(upper) | set(applied_context),
            operation_name=self._operation or base_request.operation_name,
            stdin="none",
            run_dir=(str(runtime.output_dir) if runtime.output_dir is not None
                     else base_request.run_dir),
            timeout_s=timeout_s or base_request.timeout_s,
            background=(operation_background or dynamic_background
                        or base_request.background),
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
