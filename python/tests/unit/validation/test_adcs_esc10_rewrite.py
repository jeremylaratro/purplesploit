"""Separate writer/enrollee ESC10 recipe, including private second-identity use."""
from __future__ import annotations

import json
from secrets import token_hex
from pathlib import Path

import pytest

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, CAP_AES_KEY, CAP_CCACHE, CAP_NT_HASH, CAP_PASSWORD,
    CommandRunner, Credential,
    ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding


TECHNIQUE = "ADCS-ESC10-ACCOUNT-REWRITE"


class _Runner(CommandRunner):
    def __init__(self, *, interrupt=False, wrong_mapping=False, fail_restore=False,
                 original="enroller@example.test", slash_count=1,
                 target="Administrator"):
        self.calls = []
        self.upn = original
        self.original = original
        self.interrupt = interrupt
        self.wrong_mapping = wrong_mapping
        self.fail_restore = fail_restore
        self.slash_count = slash_count
        self.target = target
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append((list(argv), env))
        if argv[:3] == ["certipy-ad", "account", "read"]:
            assert argv[argv.index("-u") + 1] == "writer@example.test"
            assert argv[argv.index("-user") + 1] == "enroller"
            output = "[*] Reading attributes for 'enroller':\n"
            if self.upn is not None:
                output += f"    userPrincipalName : {self.upn}\n"
            return RunResult(0, stdout=output)
        if argv[:3] == ["certipy-ad", "account", "update"]:
            assert self.ctx._pending_teardown is not None
            assert argv[argv.index("-u") + 1] == "writer@example.test"
            assert argv[argv.index("-user") + 1] == "enroller"
            requested = argv[argv.index("-upn") + 1] or None
            if self.fail_restore and requested == self.original:
                return RunResult(1, stdout="[-] denied")
            self.upn = requested
            return RunResult(0, stdout="[*] Successfully updated 'enroller'\n")
        if argv[:2] == ["certipy-ad", "req"]:
            assert argv[argv.index("-u") + 1] == "enroller@example.test"
            assert self.upn == f"{self.target}@example.test"
            if "-k" in argv:
                assert env and Path(env["KRB5CCNAME"]).read_bytes() == b"private-cache"
            else:
                flag = {"password": "-p", "nthash": "-hashes",
                        "aeskey": "-aesKey"}[self.enroller_kind]
                assert argv[argv.index(flag) + 1] == self.enroller_secret
                assert env == {"KRB5CCNAME": None}
            pfx_name = self.target.rstrip("$").lower() + ".pfx"
            (Path(cwd) / pfx_name).write_bytes(b"private-pfx")
            if self.interrupt:
                raise KeyboardInterrupt("private interrupt")
            return RunResult(0, stdout=(
                "[*] Successfully requested certificate\n"
                "[*] Request ID is 12\n"
                f"[*] Got certificate with UPN '{self.target}@example.test'\n"
                f"[*] Wrote certificate and private key to '{pfx_name}'\n"))
        if argv[:2] == ["certipy-ad", "auth"]:
            assert self.upn == self.original
            assert input_data == "exit\n"
            mapped = "writer" if self.wrong_mapping else self.target
            separator = "\\" * self.slash_count
            return RunResult(0, stdout=(
                f"[*] SAN UPN: '{self.target}@example.test'\n"
                f"[*] Authenticated to '192.0.2.1' as: 'u:EXAMPLE{separator}{mapped}'\n"))
        raise AssertionError(argv)


def _setup(tmp_path, *, kind="password", runner=None, retain=False):
    runner = runner or _Runner()
    runner.writer_secret = token_hex(16)
    runner.enroller_secret = token_hex(32 if kind == "aeskey" else 16)
    runner.enroller_kind = kind
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.1",
                           username="writer", password=runner.writer_secret,
                           output_dir=tmp_path, retain_access=retain)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    runner.ctx = ctx
    store = CredentialStore.from_config(cfg)
    if kind == "ccache":
        cache = tmp_path / "seed.ccache"
        cache.write_bytes(b"private-cache")
        value, channel = str(cache), CAP_CCACHE
    else:
        value = runner.enroller_secret
        channel = {"password": CAP_PASSWORD, "nthash": CAP_NT_HASH,
                   "aeskey": CAP_AES_KEY}[kind]
    store.upsert([Credential(states.cred_for("enroller@example.test"), channel,
                             value, "enroller@example.test", domain="example.test",
                             secret_type=kind, source_technique="TEST")])
    finding = NormalizedFinding(
        source={}, finding_id="rewrite-1", host="ca.example.test",
        technique=TECHNIQUE, technique_class="adcs",
        entity={"ca": "EXAMPLE-CA", "ca_host": "ca.example.test", "template": "User"},
    )
    overrides = {"account": "enroller", "account_credential": "0",
                 "impersonate": "Administrator"}
    return get_executor(TECHNIQUE), ctx, finding, overrides, runner


def test_rewrite_uses_two_identities_restores_and_destroys(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path)
    plan = ex.plan(ctx, finding, overrides)
    assert ex.verified_recipe is True
    assert len(plan.steps_preview) == 6
    assert runner.enroller_secret not in json.dumps(plan.to_dict())
    result = ex.run_composable(ctx, finding, overrides)
    assert result.complete and result.receipt["terminal_fact"]["ok"] is True
    assert result.receipt["mutation"]["rollback"]["verified"] is True
    assert runner.upn == "enroller@example.test"
    assert not list(tmp_path.glob("*.pfx"))
    assert runner.writer_secret not in json.dumps(result.receipt)
    assert runner.enroller_secret not in json.dumps(result.receipt)


def test_rewrite_accepts_selected_cache_without_exposing_it(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, kind="ccache")
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is True
    assert runner.upn == runner.original
    assert not list(tmp_path.glob(".esc10-enroller-*"))
    assert "private-cache" not in json.dumps(receipt)


@pytest.mark.parametrize("kind", ["nthash", "aeskey"])
def test_rewrite_accepts_selected_hash_or_aes_key(tmp_path, kind):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, kind=kind)
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is True
    assert runner.upn == runner.original
    assert runner.enroller_secret not in json.dumps(receipt)


def test_rewrite_accepts_certipy_escaped_domain_separator(tmp_path):
    ex, ctx, finding, overrides, _ = _setup(
        tmp_path, runner=_Runner(slash_count=4))
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is True


def test_rewrite_maps_computer_sam_after_restoring_enroller_upn(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(
        tmp_path, runner=_Runner(target="DC01$"))
    overrides["impersonate"] = "DC01$"
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is True
    assert receipt["terminal_fact"]["impersonated"] == "DC01$"
    assert runner.upn == runner.original
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert not list(tmp_path.glob("*.pfx"))


def test_rewrite_rejects_wrong_credential_without_write(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path)
    overrides["account"] = "other"
    receipt = ex.run(ctx, finding, overrides)
    assert receipt["complete"] is False
    assert "account_credential_unavailable" in receipt["errors"]
    assert runner.calls == []


def test_rewrite_interrupt_recovers_with_writer_identity(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, runner=_Runner(interrupt=True))
    with pytest.raises(KeyboardInterrupt):
        ex.run(ctx, finding, overrides)
    assert runner.upn == runner.original
    assert not list(tmp_path.glob("*.pfx"))
    assert all(argv[argv.index("-u") + 1] == "writer@example.test"
               for argv, _ in runner.calls if argv[:2] == ["certipy-ad", "account"])


def test_rewrite_failed_mapping_or_restore_never_retains(tmp_path):
    for i, runner in enumerate((_Runner(wrong_mapping=True), _Runner(fail_restore=True))):
        folder = tmp_path / str(i)
        ex, ctx, finding, overrides, runner = _setup(folder, runner=runner, retain=True)
        receipt = ex.run(ctx, finding, overrides)
        assert receipt["complete"] is False
        assert not receipt["mutation"].get("retained")
        assert not list(folder.glob("*.pfx"))


def test_rewrite_explicit_retention_keeps_only_proved_pfx(tmp_path):
    ex, ctx, finding, overrides, runner = _setup(tmp_path, retain=True)
    result = ex.run_composable(ctx, finding, overrides)
    assert result.complete and result.receipt["mutation"]["retained"] is True
    assert runner.upn == runner.original
    assert len([x for x in CredentialStore.from_config(ctx.config).load()
                if x["secret_type"] == "pfx"]) == 1
    assert (tmp_path / "administrator.pfx").is_file()
