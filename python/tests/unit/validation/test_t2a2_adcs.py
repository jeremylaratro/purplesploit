"""ADCS T2 A2: ESC4 (template ACL) and ESC7 (CA ACL) -- each a
write/ACL/CA change -> enroll -> VERIFIED restore, mirroring test_t2a1_adcs.py's
fake-tool-chain style and test_t3_write_dacl.py's non-vacuous ACL rollback style.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from purplesploit.validation import proof
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor, is_implemented
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, CommandRunner, Credential, ExecutorContext, RunResult,
    redact_argv,
)
from purplesploit.validation.findings import map_finding
from purplesploit.validation.probes import get_probe, POSTURE_PROBES, PROBE_REGISTRY


TECHNIQUES = ["ADCS-ESC4", "ADCS-ESC7"]
NT_HASH = "0123456789abcdef0123456789abcdef"
LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
PFX_BYTES = b"private-issued-pfx-payload"
CACHE_BYTES = b"private-ticket-payload"
HOST = "ca.example.test"


def _finding(technique):
    esc = technique.removeprefix("ADCS-")
    return map_finding({
        "finding_id": f"A2-{esc}", "host": HOST, "category": "adcs",
        "rule_id": "promoted-adcs-tpl",
        "line": f"AD CS CA EXAMPLE-CA AD CS template {esc}-Template ({esc})",
    })


class _Deny(AuthorizedLabProvider):
    def __init__(self, op):
        super().__init__(True)
        self.op = op

    def authorize(self, op, detail):
        return "denied" if op == self.op else "not_required"


# -------------------------------------------------------------- req/auth/nxc mixin
# Every ESC in this file reuses ESC1's own req/auth/nxc certipy chain verbatim
# (parsed by the SAME markers -- see adcs_esc1.py); only the FIRST write differs.
class _CertChainMixin:
    def _req(self, argv, cwd):
        if self.create_files and self.fail != "req":
            (Path(cwd) / self.pfx_name).write_bytes(PFX_BYTES)
        if self.stop == "req":
            raise self.failure("secret text must stay private")
        if self.fail == "req":
            return RunResult(1, stdout="[-] Request denied")
        return RunResult(0, stdout=(
            "[*] Successfully requested certificate\n"
            "[*] Certificate serial number: AABBCC001122\n"
            f"[*] Saved certificate and private key to '{self.pfx_name}'\n"))

    def _auth(self, argv, cwd):
        assert argv[argv.index("-pfx") + 1] == str(Path(cwd) / self.pfx_name)
        if self.create_files:
            (Path(cwd) / "private-victim.ccache").write_bytes(CACHE_BYTES)
        if self.stop == "auth":
            raise self.failure("secret auth text")
        if self.fail == "auth":
            return RunResult(1, stdout="[-] KDC_ERR_CLIENT_NOT_TRUSTED")
        return RunResult(0, stdout=(
            "[*] Got TGT\n"
            "[*] Saved credential cache to 'private-victim.ccache'\n"
            f"[*] Got hash for 'victim@example.test': {LM_HASH}:{self.nt_hash}\n"))

    def _nxc(self, argv):
        if self.fail == "nxc":
            return RunResult(1, stdout="[-] access denied")
        return RunResult(0, stdout="SMB server.example.test [+] victim (Pwn3d!)")


# ================================================================= ESC4
class _ESC4Runner(CommandRunner, _CertChainMixin):
    """Certipy 5 template snapshot/write/restore/read-back and cert chain."""

    def __init__(self, *, fail=None, stop=None, failure=KeyboardInterrupt,
                create_files=True, nt_hash=NT_HASH, pfx_name="private-victim.pfx",
                still_vulnerable=False, restore_fails=False):
        self.fail, self.stop, self.failure = fail, stop, failure
        self.create_files = create_files
        self.nt_hash, self.pfx_name = nt_hash, pfx_name
        self.still_vulnerable, self.restore_fails = still_vulnerable, restore_fails
        self.calls, self.envs, self.obligations = [], [], []
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(list(argv))
        self.envs.append(env)
        if argv[:2] == ["certipy-ad", "template"]:
            if "-write-default-configuration" in argv:
                assert self.ctx._pending_teardown is not None
                self.obligations.append(self.ctx._pending_teardown)
                if self.stop == "push":
                    raise self.failure("secret text must stay private")
                if self.fail == "push":
                    return RunResult(1, stdout="[-] access denied")
                return RunResult(0, stdout="[*] Successfully updated 'ESC4-Template'\n")
            if "-write-configuration" in argv:
                assert self.ctx._pending_teardown is not None
                self.obligations.append(self.ctx._pending_teardown)
                if self.restore_fails:
                    return RunResult(1, stdout="[-] restore failed")
                return RunResult(0, stdout="[*] Successfully updated 'ESC4-Template'\n")
            if "-save-configuration" in argv:
                name = argv[argv.index("-save-configuration") + 1]
                Path(cwd, name).write_text(json.dumps({
                    "enrollment": ("tampered" if self.still_vulnerable and
                                   name.endswith("restored.json") else "original"),
                    "eku": ["clientAuth"]}))
                return RunResult(0, stdout="[*] Wrote current configuration\n")
        if argv[:2] == ["certipy-ad", "req"]:
            assert self.ctx._pending_teardown is not None
            return self._req(argv, cwd)
        if argv[:2] == ["certipy-ad", "auth"]:
            return self._auth(argv, cwd)
        if argv[0] == "nxc":
            return self._nxc(argv)
        raise AssertionError(f"unexpected tool: {argv}")


def _setup(tmp_path, technique, runner, authorizer=None):
    cfg = ValidationConfig(
        domain="example.test", dc_ip="192.0.2.1", username="operator",
        password="private-operator-password", host_aliases={HOST: {"host_id": "ca01"}})
    ctx = ExecutorContext(cfg, runner, authorizer or AuthorizedLabProvider(True), tmp_path)
    runner.ctx = ctx
    return get_executor(technique), ctx, _finding(technique), runner


def test_esc4_registration_mapping_defaults_and_preview(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner())
    assert is_implemented("ADCS-ESC4")
    assert finding.technique == "ADCS-ESC4" and finding.technique_class == "adcs"
    assert finding.verified_signal is False
    assert ex.mutating and ex.recovers_credentials and ex.verified_recipe is True
    plan = ex.plan(ctx, finding)
    assert plan.terminal_kind == "cert_issued_and_used"
    assert plan.params["template"].value == "ESC4-Template"
    assert {"ca", "ca_host", "impersonate", "target_host", "ldap_scheme"} <= plan.params.keys()
    assert runner.calls == []
    assert len(plan.steps_preview) == 6


def test_esc4_template_requires_finding_or_selector(tmp_path):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner())
    finding.entity.pop("template")
    with pytest.raises(ValueError, match="template: a value is required"):
        ex.plan(ctx, finding)
    assert ex.plan(ctx, finding, {"template": "WritableTemplate"}).params["template"].value == "WritableTemplate"


def test_esc4_push_enroll_and_verified_restore(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner())
    result = ex.run_composable(ctx, finding, {"impersonate": "victim"})
    receipt = result.receipt
    assert receipt["schema"] == proof.PROOF_SCHEMA
    assert receipt["technique"] == "ADCS-ESC4" and receipt["class"] == "adcs"
    assert receipt["target"]["host_id"] == "ca01" and receipt["target"]["domain"] == "example.test"
    assert receipt["executor"]["verified_recipe"] is True
    assert result.complete and receipt["complete"]
    assert [s["name"] for s in receipt["steps"]] == [
        "template_snapshot", "template_push", "cert_request", "cert_auth", "nxc_access",
        "restore_template", "confirm_template_restored", "destroy_key_material"]
    assert all(s["ok"] for s in receipt["steps"])
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["terminal_fact"]["kind"] == "cert_issued_and_used"
    assert receipt["terminal_fact"]["proof_token"]
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["dirty"] is False
    assert receipt["mutation"]["rollback"]["performed"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert "restore original template configuration" in receipt["mutation"]["rollback"]["method"]
    assert not list(tmp_path.glob("*.pfx")) and not list(tmp_path.glob("*.ccache"))
    assert ctx._pending_teardown is None and result.teardown_obligation is None
    creds = [cap for cap in result.capabilities if isinstance(cap, Credential)]
    assert len(creds) == 1
    assert creds[0].value == NT_HASH and creds[0].channel == "nt_hash"
    assert creds[0].principal == "victim@example.test" and creds[0].secret
    blob = json.dumps(receipt)
    for secret in (NT_HASH, LM_HASH, PFX_BYTES.decode(), CACHE_BYTES.decode(),
                  "private-operator-password", "private-victim.pfx", "private-victim.ccache"):
        assert secret not in blob
    for call in runner.calls:
        display = redact_argv(call)
        for flag in ("-pfx", "-p", "-hashes"):
            if flag in call:
                assert display[display.index(flag) + 1] == "***"


def test_esc4_still_vulnerable_after_restore_is_unverified(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC4", _ESC4Runner(still_vulnerable=True))
    receipt = ex.run(ctx, finding, {"impersonate": "victim"})
    assert receipt["terminal_fact"]["ok"] is True       # cert was still issued+used
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert receipt["complete"] is False
    assert "rollback_unverified" in receipt["errors"]


@pytest.mark.parametrize("technique,runner", [
    ("ADCS-ESC4", _ESC4Runner), ("ADCS-ESC7", lambda **kw: _ESC7Runner(**kw))])
@pytest.mark.parametrize("failed", ["auth", "nxc"])
def test_esc4_esc7_failed_identity_proof_cannot_complete(
        tmp_path, technique, runner, failed):
    ex, ctx, finding, _ = _setup(tmp_path, technique, runner(fail=failed))
    receipt = ex.run(ctx, finding, {"impersonate": "victim"})
    assert receipt["terminal_fact"]["ok"] is False
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert receipt["complete"] is False


def test_esc4_push_failed_never_fabricates_proof(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner(fail="push"))
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"] is None and receipt["complete"] is False
    assert "template_push_failed" in receipt["errors"]
    # Base-class auto-recovery still forces applied=True (a failed write's own
    # exit code is never trusted as proof nothing changed) and attempts teardown.
    assert receipt["mutation"]["applied"] is True
    calls = [c[:2] for c in runner.calls]
    assert ["certipy-ad", "req"] not in calls              # never requested after a failed push


def test_esc4_req_failed_still_restores(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner(fail="req"))
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"] is None and receipt["complete"] is False
    assert "cert_request_failed" in receipt["errors"]
    assert receipt["mutation"]["applied"] is True
    # This early-return path is recovered by the BASE class's generic
    # auto-recovery (_recover_mutation -> teardown()), not by this executor's
    # own inline _rollback(): the restore/find calls DO run (visible in
    # runner.calls) but their individual step records are a local list inside
    # teardown() that the base class never merges into the receipt -- exactly
    # ESC1's own precedent (its teardown() also passes a throwaway `[]`).
    # Overall rollback.verified is still False because no cert was ever
    # issued, so there is NO key material to destroy -- vacuous absence is
    # never proof (adcs_esc1.py's own "never a false clean" rule) -> dirty.
    tool_calls = [c[:2] for c in runner.calls]
    assert tool_calls == [["certipy-ad", "template"], ["certipy-ad", "template"],
                          ["certipy-ad", "req"],
                          ["certipy-ad", "template"], ["certipy-ad", "template"]]
    assert receipt["mutation"]["rollback"]["performed"] is True
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert receipt["mutation"]["dirty"] is True
    assert "rollback_unverified" in receipt["errors"]
    assert not list(tmp_path.glob("*.pfx"))


def test_esc4_gate_denied_has_no_mutation(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC4", _ESC4Runner(), authorizer=_Deny("adcs_template_write"))
    receipt = ex.run(ctx, finding)
    assert receipt["gate"]["classifier"] == "denied"
    assert receipt["terminal_fact"] is None and not receipt["complete"]
    assert not receipt["mutation"]["applied"]
    assert not runner.calls and ctx._pending_teardown is None


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
def test_esc4_interrupted_first_write_leaves_applied_and_dirty(tmp_path, failure):
    # Interrupting the VERY FIRST write (before any cert is even requested) can
    # never be key-material-verified -- no pfx/ccache exists yet to destroy, so
    # this must ALWAYS surface as applied+dirty regardless of what the runner
    # would otherwise have written.
    runner = _ESC4Runner(stop="push", failure=failure)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC4", runner)
    if failure is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            ex.run(ctx, finding)
    else:
        receipt = ex.run(ctx, finding)
        assert receipt["complete"] is False and receipt["terminal_fact"] is None
        assert "secret text" not in json.dumps(receipt)
    artifact = ctx._last_artifact
    assert artifact["mutation"]["applied"] is True
    assert artifact["mutation"]["dirty"] is True
    assert runner.obligations and runner.obligations[0] is not None   # registered BEFORE the write


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
@pytest.mark.parametrize("create_files", [False, True])
def test_esc4_interrupted_cert_request_recovery(tmp_path, failure, create_files):
    unrelated = tmp_path / "unrelated.ccache"
    unrelated.write_bytes(b"preserve unrelated credential")
    runner = _ESC4Runner(stop="req", failure=failure, create_files=create_files)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC4", runner)
    if failure is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            ex.run(ctx, finding)
    else:
        receipt = ex.run(ctx, finding)
        assert receipt["complete"] is False and receipt["terminal_fact"] is None
        assert "secret text" not in json.dumps(receipt)
    artifact = ctx._last_artifact
    assert artifact["mutation"]["applied"] is True
    assert artifact["mutation"]["dirty"] is (not create_files)
    assert artifact["mutation"]["rollback"]["verified"] is create_files
    assert (ctx._pending_teardown is None) is create_files
    assert not list(tmp_path.glob("*.pfx"))
    assert list(tmp_path.glob("*.ccache")) == [unrelated]


class _FindRunner(CommandRunner):
    def __init__(self, output, rc=0):
        self.output, self.rc, self.calls = output, rc, []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        assert argv[:2] == ["certipy-ad", "find"]
        assert "-vulnerable" in argv
        return RunResult(self.rc, stdout=self.output)


@pytest.mark.parametrize("mode", ["positive", "negative", "unknown", "error"])
def test_esc4_precondition_probes(tmp_path, mode):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner())
    text = {"positive": ("Certificate Authorities\n"
                         "  0\n    CA Name : EXAMPLE-CA\n"
                         "    DNS Name : ca.example.test\n"
                         "Certificate Templates\n"
                         "  0\n    Template Name : ESC4-Template\n"
                         "    Certificate Authorities : EXAMPLE-CA\n"
                         "      ESC4 : User has dangerous permissions.\n"),
            "negative": "Certipy\nFound 0 certificate authorities",
            "unknown": "Certificate Templates\nOther-Template ESC1",
            "error": "Certificate Templates\nESC4-Template\nESC4"}[mode]
    runner = ctx.runner = _FindRunner(text, int(mode == "error"))
    assert "ADCS-ESC4" in PROBE_REGISTRY and "ADCS-ESC4" not in POSTURE_PROBES
    result = get_probe("ADCS-ESC4").check(ctx, finding)
    assert result.viable is (mode != "negative")
    assert result.unknown is (mode in {"unknown", "error"})
    assert len(runner.calls) == 1
    assert "private-operator-password" not in json.dumps(result.to_dict())


def test_esc4_no_vulnerable_templates_probe_disqualifies(tmp_path):
    # ESC4 is template-scoped (writable template ACL): unlike ESC6/ESC7, "no
    # vulnerable templates" DOES disprove it.
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC4", _ESC4Runner())
    ctx.runner = _FindRunner("Certificate Authorities\nFound 0 vulnerable templates")
    result = get_probe("ADCS-ESC4").check(ctx, finding)
    assert result.viable is False


# ================================================================= ESC7
class _ESC7Runner(CommandRunner, _CertChainMixin):
    """certipy-ad ca (-enable-template / -disable-template) + the ESC1
    req/auth/nxc chain + certipy-ad find -vulnerable (revert verification)."""

    def __init__(self, *, fail=None, stop=None, failure=KeyboardInterrupt,
                create_files=True, nt_hash=NT_HASH, pfx_name="private-victim.pfx",
                still_vulnerable=False, initial_enabled=False):
        self.fail, self.stop, self.failure = fail, stop, failure
        self.create_files = create_files
        self.nt_hash, self.pfx_name = nt_hash, pfx_name
        self.still_vulnerable = still_vulnerable
        self.calls, self.envs, self.obligations = [], [], []
        self.enabled = initial_enabled
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(list(argv))
        self.envs.append(env)
        if argv[:2] == ["certipy-ad", "ca"]:
            if "-list-templates" in argv:
                if self.enabled or (self.still_vulnerable and self.obligations):
                    return RunResult(0, stdout=(
                        "[*] Enabled certificate templates on 'EXAMPLE-CA':\n"
                        "    ESC7-Template\n"))
                return RunResult(0, stdout=(
                    "[*] There are no enabled certificate templates on 'EXAMPLE-CA'\n"))
            assert self.ctx._pending_teardown is not None       # before EVERY write
            self.obligations.append(self.ctx._pending_teardown)
            if "-enable-template" in argv:
                if self.stop == "enable":
                    raise self.failure("secret text must stay private")
                if self.fail == "enable":
                    return RunResult(1, stdout="[-] access denied")
                self.enabled = True
                return RunResult(0, stdout="[*] Successfully enabled 'ESC7-Template' on 'EXAMPLE-CA'\n")
            # -disable-template (revert)
            if self.fail == "revert":
                return RunResult(1, stdout="[-] revert failed")
            self.enabled = False
            return RunResult(0, stdout="[*] Successfully disabled 'ESC7-Template' on 'EXAMPLE-CA'\n")
        if argv[:2] == ["certipy-ad", "req"]:
            assert self.ctx._pending_teardown is not None
            return self._req(argv, cwd)
        if argv[:2] == ["certipy-ad", "auth"]:
            return self._auth(argv, cwd)
        if argv[0] == "nxc":
            return self._nxc(argv)
        raise AssertionError(f"unexpected tool: {argv}")


def test_esc7_registration_mapping_defaults_and_preview(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    assert is_implemented("ADCS-ESC7")
    assert finding.technique == "ADCS-ESC7" and finding.technique_class == "adcs"
    assert ex.mutating and ex.recovers_credentials and ex.verified_recipe is True
    plan = ex.plan(ctx, finding)
    assert plan.terminal_kind == "cert_issued_and_used"
    assert plan.params["template"].value == "ESC7-Template"
    assert {"ca", "ca_host", "impersonate", "target_host", "ldap_scheme"} <= plan.params.keys()
    assert runner.calls == []
    assert len(plan.steps_preview) == 6


def test_esc7_template_fallback(tmp_path):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    finding.entity.pop("template")
    assert ex.plan(ctx, finding).params["template"].value == "SubCA"


def test_esc7_enable_enroll_and_verified_revert(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    result = ex.run_composable(ctx, finding, {"impersonate": "victim"})
    receipt = result.receipt
    assert receipt["schema"] == proof.PROOF_SCHEMA
    assert receipt["technique"] == "ADCS-ESC7" and receipt["class"] == "adcs"
    assert receipt["target"]["host_id"] == "ca01" and receipt["target"]["domain"] == "example.test"
    assert result.complete and receipt["complete"]
    assert [s["name"] for s in receipt["steps"]] == [
        "ca_enable_template", "cert_request", "cert_auth", "nxc_access",
        "revert_ca_template", "confirm_ca_reverted", "destroy_key_material"]
    assert all(s["ok"] for s in receipt["steps"])
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["terminal_fact"]["proof_token"]
    assert receipt["mutation"]["applied"] is True
    assert receipt["mutation"]["dirty"] is False
    assert receipt["mutation"]["rollback"]["performed"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert "revert CA enabled-template setting" in receipt["mutation"]["rollback"]["method"]
    for call in runner.calls:
        if call[:2] == ["certipy-ad", "ca"]:
            assert call[call.index("-target") + 1] == HOST
    assert not list(tmp_path.glob("*.pfx")) and not list(tmp_path.glob("*.ccache"))
    assert ctx._pending_teardown is None and result.teardown_obligation is None
    creds = [cap for cap in result.capabilities if isinstance(cap, Credential)]
    assert len(creds) == 1
    assert creds[0].value == NT_HASH and creds[0].channel == "nt_hash"
    assert creds[0].secret
    blob = json.dumps(receipt)
    for secret in (NT_HASH, LM_HASH, PFX_BYTES.decode(), CACHE_BYTES.decode(),
                  "private-operator-password", "private-victim.pfx", "private-victim.ccache"):
        assert secret not in blob
    for call in runner.calls:
        display = redact_argv(call)
        for flag in ("-pfx", "-p", "-hashes"):
            if flag in call:
                assert display[display.index(flag) + 1] == "***"


def test_esc7_still_vulnerable_after_revert_is_unverified(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC7", _ESC7Runner(still_vulnerable=True))
    receipt = ex.run(ctx, finding, {"impersonate": "victim"})
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert receipt["complete"] is False
    assert "rollback_unverified" in receipt["errors"]


def test_esc7_enable_failed_never_fabricates_proof(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner(fail="enable"))
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"] is None and receipt["complete"] is False
    assert "ca_enable_template_failed" in receipt["errors"]
    assert receipt["mutation"]["applied"] is True
    calls = [c[:2] for c in runner.calls]
    assert ["certipy-ad", "req"] not in calls


def test_esc7_already_enabled_does_not_disable_existing_template(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC7", _ESC7Runner(initial_enabled=True))
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"] is None
    assert "ca_template_already_enabled" in receipt["errors"]
    assert not receipt["mutation"]["applied"]
    assert len(runner.calls) == 1
    assert "-list-templates" in runner.calls[0]


def test_esc7_req_failed_still_reverts(tmp_path):
    ex, ctx, finding, runner = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner(fail="req"))
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"] is None and receipt["complete"] is False
    assert "cert_request_failed" in receipt["errors"]
    assert receipt["mutation"]["applied"] is True
    tool_calls = [c[:2] for c in runner.calls]
    assert tool_calls == [["certipy-ad", "ca"], ["certipy-ad", "ca"],
                          ["certipy-ad", "req"], ["certipy-ad", "ca"],
                          ["certipy-ad", "ca"]]
    assert receipt["mutation"]["rollback"]["performed"] is True
    assert receipt["mutation"]["rollback"]["verified"] is False   # no key material was ever created
    assert not list(tmp_path.glob("*.pfx"))


def test_esc7_gate_denied_has_no_mutation(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC7", _ESC7Runner(), authorizer=_Deny("adcs_ca_manage_write"))
    receipt = ex.run(ctx, finding)
    assert receipt["gate"]["classifier"] == "denied"
    assert receipt["terminal_fact"] is None and not receipt["complete"]
    assert not receipt["mutation"]["applied"]
    assert not runner.calls and ctx._pending_teardown is None


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
def test_esc7_interrupted_first_write_leaves_applied_and_dirty(tmp_path, failure):
    runner = _ESC7Runner(stop="enable", failure=failure)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", runner)
    if failure is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            ex.run(ctx, finding)
    else:
        receipt = ex.run(ctx, finding)
        assert receipt["complete"] is False and receipt["terminal_fact"] is None
        assert "secret text" not in json.dumps(receipt)
    artifact = ctx._last_artifact
    assert artifact["mutation"]["applied"] is True
    assert artifact["mutation"]["dirty"] is True
    assert runner.obligations and runner.obligations[0] is not None


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
@pytest.mark.parametrize("create_files", [False, True])
def test_esc7_interrupted_cert_request_recovery(tmp_path, failure, create_files):
    unrelated = tmp_path / "unrelated.ccache"
    unrelated.write_bytes(b"preserve unrelated credential")
    runner = _ESC7Runner(stop="req", failure=failure, create_files=create_files)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", runner)
    if failure is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            ex.run(ctx, finding)
    else:
        receipt = ex.run(ctx, finding)
        assert receipt["complete"] is False and receipt["terminal_fact"] is None
    artifact = ctx._last_artifact
    assert artifact["mutation"]["applied"] is True
    assert artifact["mutation"]["dirty"] is (not create_files)
    assert artifact["mutation"]["rollback"]["verified"] is create_files
    assert (ctx._pending_teardown is None) is create_files
    assert not list(tmp_path.glob("*.pfx"))
    assert list(tmp_path.glob("*.ccache")) == [unrelated]


@pytest.mark.parametrize("mode", ["positive", "negative", "unknown", "error"])
def test_esc7_precondition_probes(tmp_path, mode):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    text = {"positive": "Certificate Templates\nESC7-Template\n[!] ESC7",
            "negative": "Certipy\nFound 0 certificate authorities",
            "unknown": "Certificate Templates\nOther-Template ESC1",
            "error": "Certificate Templates\nESC7-Template\nESC7"}[mode]
    runner = ctx.runner = _FindRunner(text, int(mode == "error"))
    assert "ADCS-ESC7" in PROBE_REGISTRY and "ADCS-ESC7" not in POSTURE_PROBES
    result = get_probe("ADCS-ESC7").check(ctx, finding)
    assert result.viable is (mode != "negative")
    assert result.unknown is (mode in {"unknown", "error"})
    assert "private-operator-password" not in json.dumps(result.to_dict())


def test_esc7_no_vulnerable_templates_probe_is_ca_wide(tmp_path):
    # ESC7 is a CA-ACL issue (ManageCA/ManageCertificates), not a per-template
    # setting -- like ESC6, "no vulnerable templates" does NOT disprove it.
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    ctx.runner = _FindRunner("Certificate Authorities\nFound 0 vulnerable templates")
    result = get_probe("ADCS-ESC7").check(ctx, finding)
    assert result.viable is True and result.unknown is True


def test_esc7_probe_does_not_treat_administrator_rights_as_operator_rights(tmp_path):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    ctx.runner = _FindRunner(
        "Certificate Authorities\nPermissions\n  ManageCA Principals: operator\nESC7-Template")
    result = get_probe("ADCS-ESC7").check(ctx, finding)
    assert result.viable and result.unknown


def test_esc7_probe_accepts_certipy_5_multiline_vulnerability_marker(tmp_path):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC7", _ESC7Runner())
    ctx.runner = _FindRunner(
        "Certificate Authorities\n  [!] Vulnerabilities\n"
        "    ESC7 : Current user has ManageCertificates\n"
        "Certificate Templates\nESC7-Template"
    )
    result = get_probe("ADCS-ESC7").check(ctx, finding)
    assert result.viable and not result.unknown


# ================================================================= cross-cutting
def test_both_map_to_distinct_adcs_esc_entities():
    for technique in TECHNIQUES:
        esc = technique.removeprefix("ADCS-")
        f = _finding(technique)
        assert f.technique == technique
        assert f.entity.get("esc") == esc
        assert f.technique_class == "adcs"
