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
    "no_target_hosts", "loot_store_unwritable",
    # Static engine-owned executor outcomes. These are safe identifiers (never
    # tool output) and make the unified console actionable without exposing the
    # private receipt detail that follows some tokens.
    "account_create_failed", "add_member_failed", "addcomputer_failed",
    "attempt_ledger_invalid", "attempt_ledger_unavailable",
    "ca_backup_cleanup_unverified", "ca_enable_template_failed",
    "ca_key_unavailable", "ca_template_baseline_unavailable",
    "cert_auth_failed", "cert_request_failed", "cert_request_failed_or_wrong_upn",
    "cleanup_credential_scope_invalid", "coercion_no_capture",
    "coercion_trigger_failed", "crack_failed", "dcsync_failed",
    "destructive_confirmation_denied", "destructive_gate_denied",
    "domain_sid_unresolved", "esc14_pkinit_failed", "esc14_restore_unverified",
    "esc14_subject_certificate_unavailable", "esc14_subject_pkinit_failed",
    "esc14_subject_target_login_failed", "esc14_target_login_failed",
    "esc14b_certificate_unavailable", "esc14b_mail_restore_unverified",
    "esc14b_pkinit_failed", "esc14b_target_login_failed", "forge_dir_unavailable",
    "forge_failed", "fresh_reauthentication_failed", "getst_no_ticket",
    "gpo_directory_create_unverified", "gpo_extension_baseline_invalid",
    "gpo_policy_write_unverified", "gpo_version_baseline_invalid",
    "invalid_private_spray_inputs", "invalid_user_sid", "issue_request_failed",
    "ldap_rbcd_retention_unavailable", "listener_address_unavailable",
    "listener_start_failed", "missing_auth", "missing_ca_admin_auth",
    "missing_enrollment_auth", "missing_winrm_auth", "no_aes_signing_key",
    "no_confirmed_login", "no_nt_signing_key", "no_requester_credential",
    "no_service_key", "no_signing_key", "nxc_access_failed",
    "officer_rollback_unverified", "operator_credentials_unavailable",
    "password_set_failed", "pkinit_failed", "reauth_failed",
    "retention_persistence_failed", "retention_unsupported_in_composed_chain",
    "retrieve_certificate_failed", "rfc822_mapping_unavailable_or_ambiguous",
    "roast_no_hash", "search_no_completion_marker", "shadow_no_hash",
    "smb_put_failed", "spn_write_failed", "spray_tool_unavailable",
    "strong_mapping_certificate_unavailable", "subject_mapping_unavailable_or_ambiguous",
    "target_mapping_invalid", "template_push_failed", "template_snapshot_failed",
    "ticket_admin_access_failed", "unconstrained_no_tgt",
    "unconstrained_service_hash_invalid", "upn_restore_unverified",
    "upn_update_failed", "user_sid_unresolved", "write_dacl_failed",
    "write_owner_failed",
    # Additional static precondition/readback outcomes observed across the
    # shipped executors.  Publishing the code keeps every frontend actionable;
    # arbitrary tool text still collapses to ``unspecified`` below.
    "account_lockout_observed", "add_member_not_confirmed", "authenticated_not_admin",
    "ca_artifact_baseline_occupied", "ca_artifact_baseline_unreadable",
    "ca_credential_invalid", "ca_credential_not_pfx", "ca_credential_scope_mismatch",
    "ca_credential_store_unavailable", "ca_credential_unresolved",
    "ca_esc16_flag_unconfirmed", "ca_key_backup_unconfirmed",
    "ca_publication_unconfirmed", "ca_template_already_enabled",
    "client_auth_policy_absent", "computer_credential_required",
    "domain_dump_not_confirmed", "esc14_baseline_changed",
    "esc14_mapping_already_present", "esc14_mapping_unconfirmed",
    "esc14_subject_baseline_changed", "esc14b_baseline_changed",
    "esc14b_mail_unconfirmed", "force_change_password_not_confirmed",
    "generic_all_not_confirmed", "gpo_abuse_not_confirmed",
    "gpo_abuse_task_write_not_confirmed", "gpo_directory_baseline_ambiguous",
    "gpo_task_baseline_ambiguous", "lsa_account_credential_not_recovered",
    "new_ace_already_present", "nt_hash_login_not_confirmed",
    "original_upn_unconfirmed_or_already_target", "pending_request_unconfirmed",
    "pki_acl_grant_unconfirmed", "pki_dacl_control_unconfirmed",
    "pki_dacl_unreadable", "pkinit_target_mapping_not_proved",
    "preferred_backup_key_not_recovered", "rbcd_baseline_populated_or_unreadable",
    "readback_hash_mismatch", "sam_hash_not_recovered",
    "schannel_mapping_not_proved", "search_partial", "target_equals_source",
    "target_mapping_unreadable", "target_not_principal", "target_not_user",
    "targeted_kerberoast_not_confirmed", "template_snapshot_path_exists",
    "terminal_fact_absent", "ticket_access_not_proved", "ticket_artifact_not_removed",
    "unconstrained_service_binding_required", "upn_write_not_confirmed",
    "victim_mail_already_matches", "victim_mail_unreadable",
    "write_dacl_not_confirmed", "write_owner_not_confirmed",
})
_KNOWN_ERROR_VALUES = frozenset({
    # SHARE-LOOT reports bounded/partial coverage without making the otherwise
    # successful read-only proof fail. These are static engine-owned values,
    # so publishing them is safe and materially more useful than "unspecified".
    "partial:bounds_reached", "partial:deadline", "partial:share_cap",
    "partial:subtree_denied", "inconclusive:not_a_mountpoint",
    "inconclusive:mount_privilege_unavailable",
    "inconclusive:smb_hash_mount_unsupported", "inconclusive:mount_unavailable",
})
_KNOWN_ADVISORY_TOKENS = frozenset({
    "ca_db_revocation_followup", "generic_all_unconfirmed_attempting_anyway",
    "irreversible", "no_linked_host_exercise_not_confirmed",
    "original_owner_unknown_rollback_unverifiable", "rotate_credentials",
})
_GATE_CLASSIFIERS = frozenset({"not_required", "approved", "denied"})
# Scalar identity fields safe to surface (operator-supplied, non-recovered).
_IDENTITY_ALLOW = ("host", "domain", "host_id", "name", "netbios_domain", "dc_ip")


def _error_code(value) -> str:
    normalized = str(value).strip().lower()
    if normalized in _KNOWN_ERROR_VALUES:
        return normalized
    token = normalized.split(":", 1)[0]
    return token if token in _KNOWN_ERROR_TOKENS else "unspecified"


def _advisory_code(value) -> str | None:
    """Return a controlled advisory code without publishing receipt detail."""
    parts = str(value).strip().lower().split(":", 2)
    if len(parts) < 2 or parts[0] != "advisory":
        return None
    return parts[1] if parts[1] in _KNOWN_ADVISORY_TOKENS else "advisory"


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
    identity = {
        "username", "password", "nt_hash", "aes_key", "use_kerberos_cache",
        "local_auth_host", "local_auth_realm", "service_auth_host",
        "service_auth_class",
    }
    # Scope is bound before preparation by the one runtime factory. Never let a
    # stale DC/domain hint saved on a credential override an explicit config or
    # selected inventory target. Direct adapter callers can still fill a blank
    # optional routing field from the credential reference.
    routing = {"domain", "dc_ip", "kdc_host", "dns_server", "netbios_domain"}
    overrides = {
        key: value for key, value in credential_ref.items()
        if value is not None and (
            key in identity or (key in routing and not getattr(base, key, None))
        )
    }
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
        destructive = bool(getattr(ex, "destructive", False))
        # Executor internals may describe a destructive action as mutating too,
        # but the public broker posture is an exclusive classification.  A
        # destructive command must not simultaneously render as ordinary
        # mutating work in web/CLI/TUI policy decisions.
        mutating = bool(getattr(ex, "mutating", False)) and not destructive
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
        if config.collect_creds:
            from purplesploit.validation.credential_store import CredentialStore

            store = CredentialStore.from_config(config)

            def collect(capabilities):
                try:
                    store.upsert(capabilities)
                except Exception as exc:
                    # Persistence must never alter proof truth or reach a public
                    # result; retain diagnostics only on the private context.
                    ctx._private_errors.append(str(exc))

            ctx.on_capabilities = collect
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
        advisory_codes = [code for value in errors
                          if (code := _advisory_code(value)) is not None]
        error_codes = [_error_code(value) for value in errors
                       if _advisory_code(value) is None]
        if not composed.complete and not error_codes:
            # An executor can express failure only through a failed step. Never
            # publish an unexplained incomplete receipt to any surface.
            error_codes = ["incomplete"]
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
            "error_codes": error_codes,
            "advisory_codes": advisory_codes,
        }
