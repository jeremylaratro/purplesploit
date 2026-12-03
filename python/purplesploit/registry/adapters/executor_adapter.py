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
                    JobResult, Runtime, RegistryError)


# Listener-based executors run a background process (ADR-001 chassis).
_BACKGROUND_TECHNIQUES = frozenset({"COERCION", "NTLM-RELAY", "UNCONSTRAINED-DELEG"})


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

        spec = self.describe()

        def execute(provided: dict) -> JobResult:
            return self._run(ex, ctx, finding, provided)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements)

    # -- submit body ---------------------------------------------------------
    def _run(self, ex, ctx, finding, provided: dict) -> JobResult:
        from purplesploit.validation.recommend import ParamValidationError

        overrides = provided or None
        try:
            composed = ex.run_composable(ctx, finding, overrides=overrides)
        except ParamValidationError as exc:
            return JobResult(self.id, "technique", "error",
                             public={"schema": "purplesploit.proof.v1",
                                     "status": "error",
                                     "reason": f"param_error: {exc}"},
                             _private=None)
        # EXTRACT ONLY THE PUBLIC RECEIPT. The ComposableResult (with its
        # secret capabilities/teardown/reveals) is kept by reference only.
        receipt = composed.receipt
        status = "complete" if composed.complete else "incomplete"
        return JobResult(self.id, "technique", status,
                         public=receipt, _private=composed)
