"""ESC10 self-account UPN path: restoration before Schannel use is mandatory."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from purplesploit.validation.executors import is_implemented
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors.base import CommandRunner, RunResult
from .test_t2a1_adcs import _setup, _Deny


class _Runner(CommandRunner):
    def __init__(self, *, wrong_cert_upn=False, wrong_mapping=False,
                 fail_restore=False, no_original=False, unreadable=False,
                 fail_write=False):
        self.wrong_cert_upn = wrong_cert_upn
        self.wrong_mapping = wrong_mapping
        self.fail_restore = fail_restore
        self.unreadable = unreadable
        self.fail_write = fail_write
        self.upn = None if no_original else "operator@example.test"
        self.original_upn = self.upn
        self.calls = []
        self.auth_input = None
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append(list(argv))
        if argv[1] != "auth":
            assert argv[argv.index("-u") + 1] == "operator@example.test"
        if argv[:3] == ["certipy-ad", "account", "read"]:
            if self.unreadable:
                return RunResult(0, stdout="[*] LDAP connection closed\n")
            if self.upn is None:
                return RunResult(0, stdout="[*] Reading attributes for 'operator':\n")
            return RunResult(0, stdout=(
                "[*] Reading attributes for 'operator':\n"
                f"    userPrincipalName : {self.upn}\n"))
        if argv[:3] == ["certipy-ad", "account", "update"]:
            assert self.ctx._pending_teardown is not None
            upn = argv[argv.index("-upn") + 1]
            if self.fail_write and upn == "Administrator@example.test":
                return RunResult(1, stdout="[-] access denied")
            if self.fail_restore and upn == "operator@example.test":
                return RunResult(1, stdout="[-] access denied")
            self.upn = upn or None
            return RunResult(0, stdout="[*] Successfully updated 'operator'\n")
        if argv[:2] == ["certipy-ad", "req"]:
            assert self.upn == "Administrator@example.test"
            (Path(cwd) / "administrator.pfx").write_bytes(b"private cert")
            cert_upn = ("operator@example.test" if self.wrong_cert_upn
                        else "Administrator@example.test")
            return RunResult(0, stdout=(
                "[*] Successfully requested certificate\n"
                "[*] Request ID is 12\n"
                f"[*] Got certificate with UPN '{cert_upn}'\n"
                "[*] Wrote certificate and private key to 'administrator.pfx'\n"))
        if argv[:2] == ["certipy-ad", "auth"]:
            assert self.upn == self.original_upn
            assert "-ldap-shell" in argv
            self.auth_input = input_data
            mapped = "operator" if self.wrong_mapping else "Administrator"
            return RunResult(0, stdout=(
                "[*] SAN UPN: 'Administrator@example.test'\n"
                f"[*] Authenticated to '192.0.2.1' as: 'u:EXAMPLE\\{mapped}'\n"))
        raise AssertionError(argv)


def test_esc10_restores_upn_before_schannel_and_destroys_pfx(tmp_path):
    runner = _Runner()
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    assert is_implemented("ADCS-ESC10") and finding.technique == "ADCS-ESC10"
    assert ex.verified_recipe is True and ex.recovers_credentials is False
    plan = ex.plan(ctx, finding)
    assert len(plan.steps_preview) == 6
    result = ex.run_composable(ctx, finding)
    receipt = result.receipt
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert result.complete and not result.capabilities
    assert runner.auth_input == "exit\n" and runner.upn == "operator@example.test"
    assert not list(tmp_path.glob("*.pfx"))
    assert "private-operator-password" not in json.dumps(receipt)
    names = [c[1] for c in runner.calls]
    assert names == ["account", "account", "account", "req", "account", "account", "auth"]


@pytest.mark.parametrize("kwargs", [
    {"wrong_cert_upn": True},
    {"wrong_mapping": True},
    {"fail_restore": True},
])
def test_esc10_never_proves_wrong_or_dirty_mapping(tmp_path, kwargs):
    runner = _Runner(**kwargs)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"] is None or receipt["terminal_fact"]["ok"] is False
    assert receipt["complete"] is False
    assert runner.upn == "operator@example.test" or kwargs.get("fail_restore")
    if kwargs.get("fail_restore"):
        assert receipt["mutation"]["dirty"] is True


def test_esc10_confirmed_missing_original_is_restored_by_deletion(tmp_path):
    runner = _Runner(no_original=True)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    receipt = ex.run(ctx, finding)
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert runner.upn is None
    assert any(c[-2:] == ["-upn", ""] for c in runner.calls)


def test_esc10_unreadable_original_or_denied_gate_has_no_write(tmp_path):
    runner = _Runner(unreadable=True)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    receipt = ex.run(ctx, finding)
    assert not receipt["mutation"]["applied"]
    assert len(runner.calls) == 1

    runner = _Runner(no_original=True, fail_write=True)
    ex, ctx, finding, _ = _setup(tmp_path / "write-denied", "ADCS-ESC10", runner)
    receipt = ex.run(ctx, finding)
    assert not receipt["mutation"]["applied"]
    assert not receipt["mutation"].get("dirty")
    assert runner.upn is None

    runner = _Runner()
    ex, ctx, finding, _ = _setup(tmp_path / "deny", "ADCS-ESC10", runner,
                                 _Deny("adcs_account_upn_write"))
    receipt = ex.run(ctx, finding)
    assert receipt["gate"]["classifier"] == "denied"
    assert not receipt["mutation"]["applied"]
    assert len(runner.calls) == 1


def test_esc10_denied_certificate_request_restores_upn(tmp_path):
    runner = _Runner()
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner,
                                 _Deny("adcs_cert_request"))
    receipt = ex.run(ctx, finding)
    assert receipt["gate"] == {"classifier": "denied", "op": "adcs_cert_request"}
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert runner.upn == "operator@example.test"
    assert all(call[1] not in ("req", "auth") for call in runner.calls)


def test_esc10_retains_only_proved_pfx_after_upn_restoration(tmp_path):
    runner = _Runner()
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    ctx.config = replace(ctx.config, retain_access=True, output_dir=tmp_path)
    result = ex.run_composable(ctx, finding)
    receipt = result.receipt
    assert result.complete and receipt["complete"] is True
    assert receipt["mutation"]["retained"] is True
    assert receipt["mutation"]["dirty"] is False
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert runner.upn == "operator@example.test"
    assert (tmp_path / "administrator.pfx").is_file()
    assert (tmp_path / "administrator.pfx").stat().st_mode & 0o777 == 0o600
    entries = CredentialStore.from_config(ctx.config).load()
    assert len(entries) == 1
    assert entries[0]["principal"] == "Administrator@example.test"
    assert entries[0]["secret_type"] == "pfx"
    assert entries[0]["auth_usable"] is False
    assert "private cert" not in json.dumps(receipt)
    assert "pfx_base64" not in json.dumps(receipt)
    assert len(result.capabilities) == 1
    assert result.capabilities[0].channel == "pfx"


@pytest.mark.parametrize("kwargs", [
    {"wrong_mapping": True},
    {"fail_restore": True},
])
def test_esc10_retain_never_keeps_unproved_path(tmp_path, kwargs):
    runner = _Runner(**kwargs)
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    ctx.config = replace(ctx.config, retain_access=True, output_dir=tmp_path)
    receipt = ex.run(ctx, finding)
    assert receipt["complete"] is False
    assert not receipt["mutation"].get("retained")
    assert CredentialStore.from_config(ctx.config).load() == []
    assert not list(tmp_path.glob("*.pfx"))


def test_esc10_retain_store_failure_cleans_up(tmp_path, monkeypatch):
    runner = _Runner()
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC10", runner)
    ctx.config = replace(ctx.config, retain_access=True, output_dir=tmp_path)
    monkeypatch.setattr(ex, "_retained_pfx", lambda *args: (_ for _ in ()).throw(OSError()))
    receipt = ex.run(ctx, finding)
    assert receipt["complete"] is False
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert "retention_persistence_failed" in receipt["errors"]
    assert runner.upn == "operator@example.test"
    assert not list(tmp_path.glob("*.pfx"))
