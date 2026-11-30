"""Separate-account ESC9: target-bound PKINIT and complete key cleanup."""
from __future__ import annotations

import json
from pathlib import Path
from secrets import token_hex

import pytest

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, CAP_NT_HASH, CAP_PASSWORD, CommandRunner, Credential,
    ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding


TECHNIQUE = "ADCS-ESC9-ACCOUNT-REWRITE"


class _Runner(CommandRunner):
    def __init__(self, *, sid_extension=False, wrong_principal=False,
                 fail_access=False, interrupt_access=False):
        self.upn = "enroller@example.test"
        self.original = self.upn
        self.calls = []
        self.sid_extension = sid_extension
        self.wrong_principal = wrong_principal
        self.fail_access = fail_access
        self.interrupt_access = interrupt_access
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append((list(argv), env))
        if argv[:3] == ["certipy-ad", "account", "read"]:
            assert argv[argv.index("-u") + 1] == "writer@example.test"
            return RunResult(0, stdout=(
                "[*] Reading attributes for 'enroller':\n"
                f"    userPrincipalName : {self.upn}\n"))
        if argv[:3] == ["certipy-ad", "account", "update"]:
            assert self.ctx._pending_teardown is not None
            assert argv[argv.index("-u") + 1] == "writer@example.test"
            self.upn = argv[argv.index("-upn") + 1] or None
            return RunResult(0, stdout="[*] Successfully updated 'enroller'\n")
        if argv[:2] == ["certipy-ad", "req"]:
            assert self.upn == "Administrator@example.test"
            assert argv[argv.index("-u") + 1] == "enroller@example.test"
            flag = "-hashes" if self.enroller_kind == "nthash" else "-p"
            assert argv[argv.index(flag) + 1] == self.enroller_secret
            assert env == {"KRB5CCNAME": None}
            (Path(cwd) / "administrator.pfx").write_bytes(b"synthetic-pfx")
            sid_line = ("[*] Certificate object SID is 'S-1-5-21-1-2-3-4'\n"
                        if self.sid_extension else
                        "[*] Certificate has no object SID\n")
            return RunResult(0, stdout=(
                "[*] Successfully requested certificate\n"
                "[*] Request ID is 1\n"
                "[*] Got certificate with UPN 'Administrator@example.test'\n"
                + sid_line +
                "[*] Wrote certificate and private key to 'administrator.pfx'\n"))
        if argv[:2] == ["certipy-ad", "auth"]:
            assert self.upn == self.original
            assert argv[argv.index("-username") + 1] == "Administrator"
            (Path(cwd) / "administrator.ccache").write_bytes(b"synthetic-ticket")
            principal = "other@example.test" if self.wrong_principal else "Administrator@example.test"
            return RunResult(0, stdout=(
                "[*] SAN UPN: 'Administrator@example.test'\n"
                f"[*] Using principal: '{principal}'\n"
                "[*] Got TGT\n"
                "[*] Wrote credential cache to 'administrator.ccache'\n"
                f"[*] Got hash for 'Administrator@example.test': {self.hash_secret}\n"))
        if argv[:2] == ["nxc", "smb"]:
            assert env and Path(env["KRB5CCNAME"]).read_bytes() == b"synthetic-ticket"
            if self.interrupt_access:
                raise KeyboardInterrupt("synthetic interrupt")
            if self.fail_access:
                return RunResult(1, stdout="[-] SMB authentication failed")
            return RunResult(0, stdout="SMB 192.0.2.1 [+] EXAMPLE\\Administrator")
        raise AssertionError(argv)


def _setup(tmp_path, *, runner=None, retain=False, store_initial=True):
    runner = runner or _Runner()
    runner.writer_secret = token_hex(16)
    runner.enroller_secret = token_hex(16)
    runner.enroller_kind = "password"
    runner.hash_secret = token_hex(16)
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.1",
                           username="writer", password=runner.writer_secret,
                           output_dir=tmp_path, retain_access=retain)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    runner.ctx = ctx
    if store_initial:
        CredentialStore.from_config(cfg).upsert([
            Credential(states.cred_for("enroller@example.test"), CAP_PASSWORD,
                       runner.enroller_secret, "enroller@example.test",
                       domain="example.test", secret_type="password",
                       source_technique="TEST")])
    finding = NormalizedFinding(
        source={}, finding_id="esc9-rewrite", host="ca.example.test",
        technique=TECHNIQUE, technique_class="adcs",
        entity={"ca": "EXAMPLE-CA", "ca_host": "ca.example.test", "template": "ESC9"},
    )
    overrides = {"account": "enroller", "account_credential": "0",
                 "impersonate": "Administrator"}
    return get_executor(TECHNIQUE), ctx, finding, overrides, runner


def test_rewrite_proves_pkinit_ticket_and_destroys_key_material(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path)
    plan = ex.plan(ctx, finding, overrides)
    assert runner.enroller_secret not in json.dumps(plan.to_dict())
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is True
    assert receipt["terminal_fact"]["impersonated"] == "Administrator"
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert runner.upn == runner.original
    assert not list(tmp_path.glob("*.pfx"))
    assert not list(tmp_path.glob("*.ccache"))
    for secret in (runner.writer_secret, runner.enroller_secret, runner.hash_secret):
        assert secret not in json.dumps(receipt)


def test_rewrite_emits_target_hash_for_a_successor_hop(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path)
    result = ex.run_composable(ctx, finding, overrides)
    assert result.complete is True
    assert any(isinstance(cap, Credential) and cap.channel == CAP_NT_HASH
               and cap.principal.casefold() == "administrator@example.test"
               and cap.value == runner.hash_secret for cap in result.capabilities)
    assert runner.hash_secret not in json.dumps(result.receipt)


def test_shadow_credential_hands_b_hash_to_esc9_rewrite(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, store_initial=False)

    class ShadowRunner(CommandRunner):
        def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
            assert argv[:3] == ["certipy-ad", "shadow", "auto"]
            return RunResult(0, stdout=(
                "[*] Got hash for 'enroller@example.test': "
                f"{runner.enroller_secret}\n"
                "[*] Successfully restored the old Key Credentials\n"))

    shadow_ctx = ExecutorContext(ctx.config, ShadowRunner(),
                                 AuthorizedLabProvider(True), tmp_path)
    shadow_finding = NormalizedFinding(
        source={}, finding_id="shadow-b", host="enroller.example.test",
        technique="SHADOW-CREDS", technique_class="shadow_creds", entity={})
    shadow = get_executor("SHADOW-CREDS").run_composable(
        shadow_ctx, shadow_finding, {"account": "enroller"})
    assert shadow.complete is True
    assert any(isinstance(cap, Credential) and cap.channel == CAP_NT_HASH
               and cap.principal.casefold() == "enroller@example.test"
               for cap in shadow.capabilities)
    CredentialStore.from_config(ctx.config).upsert(shadow.capabilities)
    runner.enroller_kind = "nthash"
    result = ex.run_composable(ctx, finding, overrides)
    assert result.complete is True
    assert runner.upn == runner.original
    assert any(isinstance(cap, Credential) and cap.channel == CAP_NT_HASH
               and cap.principal.casefold() == "administrator@example.test"
               for cap in result.capabilities)
    assert runner.enroller_secret not in json.dumps(shadow.receipt)
    assert runner.enroller_secret not in json.dumps(result.receipt)


def test_rewrite_rejects_certificate_with_sid_extension(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, runner=_Runner(sid_extension=True))
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is False
    assert runner.upn == runner.original
    assert not list(tmp_path.glob("*.pfx"))
    assert not any(argv[:2] == ["certipy-ad", "auth"] for argv, _ in runner.calls)


def test_rewrite_rejects_wrong_pkinit_principal(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, runner=_Runner(wrong_principal=True))
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is False
    assert "pkinit_target_mapping_not_proved" in receipt["errors"]
    assert runner.upn == runner.original
    assert not list(tmp_path.glob("*.ccache"))


def test_rewrite_rejects_failed_ticket_access(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, runner=_Runner(fail_access=True))
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is False
    assert "ticket_access_not_proved" in receipt["errors"]
    assert runner.upn == runner.original
    assert not list(tmp_path.glob("*.pfx"))
    assert not list(tmp_path.glob("*.ccache"))


def test_rewrite_interrupt_restores_and_removes_ticket(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path,
        runner=_Runner(interrupt_access=True))
    with pytest.raises(KeyboardInterrupt):
        ex.run(ctx, finding, overrides)
    assert runner.upn == runner.original
    assert not list(tmp_path.glob("*.pfx"))
    assert not list(tmp_path.glob("*.ccache"))


def test_rewrite_retains_proved_pfx_and_ticket(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, retain=True)
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is True
    assert receipt["mutation"]["retained"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert runner.upn == runner.original
    stored = CredentialStore.from_config(ctx.config).load()
    retained = [e for e in stored if e["source_technique"] == TECHNIQUE]
    assert {e["secret_type"] for e in retained} == {"pfx", "ccache"}
    assert {e["auth_usable"] for e in retained if e["secret_type"] == "ccache"} == {True}
    assert len(list(tmp_path.glob("*.pfx"))) == 1
    assert len(list(tmp_path.glob("*.ccache"))) == 1
