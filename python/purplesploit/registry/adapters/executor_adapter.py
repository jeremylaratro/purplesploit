"""Adapt a ``ValidationExecutor`` into a registry capability.

The adapter ADAPTS -- it never rewrites recipe logic. ``submit`` routes to
``ValidationExecutor.run_composable`` (NEVER ``execute``): that path builds and
scrubs the ``proof.v1`` receipt and returns a :class:`ComposableResult` whose
PUBLIC ``receipt`` is split from the SECRET, engine-only ``capabilities`` /
``teardown_obligation`` / reveals. The adapter extracts ONLY ``receipt`` into the
public envelope; the whole :class:`ComposableResult` is held by reference on
``JobResult._private`` and is never serialized. Reveals, capabilities, and
teardown obligations therefore never reach a surface.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Optional

from ..schema import from_validation_paramspec
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, RegistryError, make_job_result,
                    record_diagnostic)


# Listener-based executors run a background process (ADR-001 chassis).
_BACKGROUND_TECHNIQUES = frozenset({"COERCION", "NTLM-RELAY", "UNCONSTRAINED-DELEG"})

# HIGH-2: a proof receipt is not intrinsically secret-free -- build_receipt
# serializes arbitrary artifact error strings and identity fields verbatim
# (validation/proof.py), so a custom/edge executor returning errors=[<secret>]
# would otherwise land that secret in the public envelope. The adapter therefore
# does NOT serialize receipt free-text verbatim: error strings collapse to
# controlled codes, and only an allowlist of scalar identity fields is exposed.
_KNOWN_ERROR_TOKENS = frozenset({
    "gate_denied", "missing_dependency", "executor_exception", "stub_not_implemented",
    "retention_unsupported", "service_ticket_target_unsupported",
    "local_credential_unsupported", "rollback_unverified", "teardown_exception",
    "local_login_failed", "laps_no_password", "laps_pw_unparsed", "param_error",
    "no_terminal_fact", "incomplete", "timeout",
})
_GATE_CLASSIFIERS = frozenset({"not_required", "approved", "denied"})
# Scalar identity fields safe to surface (operator-supplied, non-recovered).
_IDENTITY_ALLOW = ("host", "domain", "host_id", "name", "netbios_domain", "dc_ip")


def _error_code(value) -> str:
    token = str(value).split(":", 1)[0].strip().lower()
    return token if token in _KNOWN_ERROR_TOKENS else "unspecified"


def _coerce_finding(target_or_finding: Any, technique: str,
                    technique_class: str):
    """Return a NormalizedFinding bound to this technique.

    Accepts an existing NormalizedFinding, a raw aranum finding dict (mapped),
    a ``{host, entity, ...}`` dict, a bare host string, or ``None``.
    """
    from purplesploit.validation.findings import NormalizedFinding, map_finding

    if isinstance(target_or_finding, NormalizedFinding):
        finding = target_or_finding
        if not finding.technique:
            finding.technique = technique
            finding.technique_class = technique_class
        return finding
    if isinstance(target_or_finding, dict):
        raw = target_or_finding
        # A raw aranum finding (has rule_id/category/line) -> map it.
        if {"rule_id", "category", "line"} & set(raw):
            mapped = map_finding(raw)
            if not mapped.technique:
                mapped.technique = technique
                mapped.technique_class = technique_class
            return mapped
        return NormalizedFinding(
            source=raw,
            finding_id=str(raw.get("finding_id", "")),
            logical_id=str(raw.get("logical_id", "")),
            host=str(raw.get("host", "")),
            technique=technique, technique_class=technique_class,
            entity=dict(raw.get("entity", {})),
        )
    host = "" if target_or_finding is None else str(target_or_finding)
    return NormalizedFinding(source={"host": host}, host=host,
                             technique=technique, technique_class=technique_class)


def _build_config(runtime: Runtime, credential_ref: Optional[dict]):
    """Merge a credential_ref onto the operator's base ValidationConfig."""
    base = runtime.validation_config
    if base is None:
        raise RegistryError(
            "validation capabilities need runtime.validation_config "
            "(domain + dc_ip are required)")
    if not credential_ref:
        return base
    allowed = {
        "domain", "dc_ip", "username", "password", "nt_hash", "aes_key",
        "kdc_host", "dns_server", "netbios_domain",
    }
    overrides = {k: v for k, v in credential_ref.items() if k in allowed and v is not None}
    return dataclasses.replace(base, **overrides) if overrides else base


class ExecutorCapabilityAdapter(CapabilityProvider):
    """Wrap one ``ValidationExecutor`` class as a registry capability."""

    def __init__(self, technique: str, executor_cls: type):
        self._technique = technique
        self._cls = executor_cls

    @property
    def id(self) -> str:
        return f"validation/{self._technique}"

    # -- describe (static / coarse) -----------------------------------------
    def describe(self) -> CapabilitySpec:
        ex = self._cls()
        mutating = bool(getattr(ex, "mutating", False))
        destructive = bool(getattr(ex, "destructive", False))
        mode = "background" if self._technique in _BACKGROUND_TECHNIQUES else "sync"
        return CapabilitySpec(
            id=self.id,
            name=self._technique,
            category=getattr(ex, "technique_class", "") or "validation",
            surface_kind="technique",
            execution_mode=mode,
            description=(getattr(ex, "recipe_ref", "") or ""),
            cred_requirements=("domain", "dc_ip", "credential"),
            coarse_params=(),              # params need ctx+finding -> bound at prepare
            metadata={
                "technique": self._technique,
                "technique_class": getattr(ex, "technique_class", ""),
                "terminal_kind": getattr(ex, "terminal_kind", ""),
                "mutating": mutating,
                "destructive": destructive,
                "read_only": not (mutating or destructive),
                "verified_recipe": bool(getattr(ex, "verified_recipe", False)),
            },
        )

    # -- prepare (bind ExecutorContext + finding) ---------------------------
    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        from purplesploit.validation.executors.base import (
            ExecutorContext, SubprocessRunner, AuthorizedLabProvider)

        ex = self._cls()
        config = _build_config(runtime, credential_ref)
        runner = runtime.command_runner or SubprocessRunner(
            default_timeout=getattr(config, "tool_timeout_s", 300))
        authorizer = runtime.authorizer or AuthorizedLabProvider(
            getattr(config, "authorized", True))
        output_dir = runtime.output_dir or getattr(config, "output_dir", Path("./validation-run"))
        ctx = ExecutorContext(config=config, runner=runner, authorizer=authorizer,
                              output_dir=output_dir)
        finding = _coerce_finding(target_or_finding, self._technique,
                                  getattr(ex, "technique_class", ""))

        specs = ex.param_specs(ctx, finding)
        bound = [from_validation_paramspec(s) for s in specs]

        # HIGH-1: the PUBLIC identity is built from the VALIDATED OPERATOR INPUTS
        # captured here (the finding host + the operator's domain/dc_ip) -- NOT
        # from the provider's target_identity() return, which could carry a secret
        # even in an allowlisted field.
        public_identity = {
            key: str(value)
            for key, value in (("host", getattr(finding, "host", "")),
                               ("domain", getattr(config, "domain", "")),
                               ("dc_ip", getattr(config, "dc_ip", "")))
            if value
        }

        spec = self.describe()

        def execute(provided: dict) -> JobResult:
            return self._run(ex, ctx, finding, provided, public_identity)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements)

    # -- submit body ---------------------------------------------------------
    def _run(self, ex, ctx, finding, provided: dict, public_identity: dict) -> JobResult:
        from purplesploit.validation.recommend import ParamValidationError

        overrides = provided or None
        try:
            composed = ex.run_composable(ctx, finding, overrides=overrides)
        except ParamValidationError:
            # Operator-override validation failed; keep detail private (BLOCKER-2).
            return make_job_result(
                self.id, "technique", "error",
                public=self._error_receipt("param_error"), private=None)
        except Exception as exc:  # defensive; exception text stays PRIVATE (HIGH-2)
            diag_id = record_diagnostic(repr(exc))
            return make_job_result(
                self.id, "technique", "error",
                public=self._error_receipt("adapter_exception"),
                private={"diagnostic_id": diag_id})
        # Build a SANITIZED public receipt (never serialize receipt free-text
        # verbatim). The whole ComposableResult -- receipt + secret
        # capabilities/teardown/reveals -- is kept private, by reference only.
        public = self._project_receipt(ex, composed, public_identity)
        status = "complete" if composed.complete else "incomplete"
        return make_job_result(self.id, "technique", status,
                               public=public, private=composed)

    def _error_receipt(self, error_code: str) -> dict:
        return {"schema": "proof.v1", "technique": self._technique,
                "status": "error", "complete": False, "terminal_ok": False,
                "error_codes": [error_code]}

    def _project_receipt(self, ex, composed, public_identity: dict) -> dict:
        """PUBLIC receipt projection: registry-owned structure + validated fields.

        Technique/class/terminal_kind/mutating come from the executor CLASS (not
        the receipt). The identity is the operator-derived ``public_identity``
        captured at prepare -- the provider's target_identity() return is NOT
        trusted (HIGH-1). Errors collapse to controlled codes; step names stay
        private (only ``ok`` bools + a count are public). No receipt free-text is
        serialized verbatim.
        """
        receipt = composed.receipt if isinstance(composed.receipt, dict) else {}
        tf = receipt.get("terminal_fact") if isinstance(receipt.get("terminal_fact"), dict) else {}
        gate = receipt.get("gate") if isinstance(receipt.get("gate"), dict) else {}
        steps = receipt.get("steps") if isinstance(receipt.get("steps"), list) else []
        errors = receipt.get("errors") if isinstance(receipt.get("errors"), list) else []
        classifier = gate.get("classifier")
        return {
            "schema": "proof.v1",
            "technique": self._technique,                      # registry-owned
            "class": getattr(ex, "technique_class", "") or "",
            "terminal_kind": getattr(ex, "terminal_kind", "") or "",
            "mutating": bool(getattr(ex, "mutating", False)),
            "complete": bool(composed.complete),
            "status": "complete" if composed.complete else "incomplete",
            "terminal_ok": bool(tf.get("ok")),
            "gate_classifier": classifier if classifier in _GATE_CLASSIFIERS else "unknown",
            # operator-derived identity ONLY (never provider-returned values)
            "target": {k: v for k, v in public_identity.items() if k in _IDENTITY_ALLOW},
            "step_count": len(steps),
            "steps_ok": [bool(s.get("ok")) for s in steps if isinstance(s, dict)],
            "error_codes": [_error_code(e) for e in errors],
        }
