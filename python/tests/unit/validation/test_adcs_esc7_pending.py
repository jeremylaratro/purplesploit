"""ManageCertificates approval path through the production executor contract."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor, is_implemented
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider,
    CommandRunner,
    Credential,
    ExecutorContext,
    RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import PROBE_REGISTRY


SECRET = "a" * 32
HOST = "ca.example.test"


class PendingRunner(CommandRunner):
    def __init__(self, fail=None, interrupt=None):
        self.fail, self.interrupt = fail, interrupt
        self.calls = []
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        name = (
            "request"
            if "-template" in argv
            else "issue"
            if "-issue-request" in argv
            else "retrieve"
            if "-retrieve" in argv
            else "auth"
            if argv[:2] == ["certipy-ad", "auth"]
            else "access"
        )
        self.calls.append((name, list(argv), cwd, input_data))
        if name in ("request", "issue", "retrieve"):
            assert self.ctx._pending_teardown is not None
        if name == "request":
            assert input_data == "y\n"
            if self.fail != "request":
                (Path(cwd) / "42.key").write_text("private key")
            if self.interrupt == name:
                raise KeyboardInterrupt("private interrupted output")
            if self.fail == name:
                return RunResult(1, stdout="[-] request refused")
            return RunResult(
                0,
                stdout=(
                    "[*] Request ID is 42\n"
                    "[-] Got error while requesting certificate: denied\n"
                    "[*] Wrote private key to '42.key'\n"
                ),
            )
        if self.interrupt == name:
            raise KeyboardInterrupt("private interrupted output")
        if self.fail == name:
            return RunResult(1, stdout="[-] stage failed")
        if name == "issue":
            assert argv[argv.index("-issue-request") + 1] == "42"
            return RunResult(0, stdout="[*] Successfully issued certificate request ID 42")
        if name == "retrieve":
            assert argv[argv.index("-retrieve") + 1] == "42"
            (Path(cwd) / "victim.pfx").write_text("private pfx")
            return RunResult(
                0,
                stdout=(
                    "[*] Loaded private key from '42.key'\n"
                    "[*] Wrote certificate and private key to 'victim.pfx'\n"
                ),
            )
        if name == "auth":
            assert Path(argv[argv.index("-pfx") + 1]).is_file()
            (Path(cwd) / "victim.ccache").write_text("private ticket")
            identity = (
                "other@example.test" if self.fail == "wrong_identity" else "victim@example.test"
            )
            return RunResult(
                0,
                stdout=(
                    "[*] Got TGT\n"
                    "[*] Saved credential cache to 'victim.ccache'\n"
                    f"[*] Got hash for '{identity}': {SECRET}:{SECRET}\n"
                ),
            )
        assert env and Path(env["KRB5CCNAME"]).is_file()
        return RunResult(0, stdout="SMB target.example.test [+] victim (Pwn3d!)")


def setup(tmp_path, fail=None, interrupt=None, output_dir=None):
    runner = PendingRunner(fail, interrupt)
    cfg = ValidationConfig(
        domain="example.test",
        dc_ip="192.0.2.1",
        username="officer",
        password="private-operator-password",
        host_aliases={HOST: {"host_id": "ca01"}},
    )
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), output_dir or tmp_path)
    runner.ctx = ctx
    finding = NormalizedFinding(
        source={},
        finding_id="pending",
        host=HOST,
        technique="ADCS-ESC7-PENDING",
        technique_class="adcs",
        entity={"ca": "EXAMPLE-CA", "ca_host": HOST, "template": "SubCA"},
    )
    return get_executor(finding.technique), ctx, finding, runner


def test_registered_operator_route_and_typed_handoff(tmp_path):
    ex, ctx, finding, runner = setup(tmp_path)
    assert is_implemented("ADCS-ESC7-PENDING")
    assert "ADCS-ESC7-PENDING" in PROBE_REGISTRY
    assert ex.plan(
        ctx, finding, {"impersonate": "victim", "target_host": "target.example.test"}
    ).mutating
    assert not runner.calls
    result = ex.run_composable(
        ctx, finding, {"impersonate": "victim", "target_host": "target.example.test"}
    )
    receipt = result.receipt
    assert result.complete and receipt["complete"]
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert [s["name"] for s in receipt["steps"]] == [
        "pending_request",
        "issue_request",
        "retrieve_certificate",
        "cert_auth",
        "nxc_access",
        "destroy_key_material",
    ]
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["terminal_fact"]["request_id"] == "42"
    creds = [cap for cap in result.capabilities if isinstance(cap, Credential)]
    assert len(creds) == 1 and creds[0].value == SECRET
    assert creds[0].principal == "victim@example.test"
    assert not list(tmp_path.glob("esc7-pending-*"))
    assert SECRET not in json.dumps(receipt)
    assert "private-operator-password" not in json.dumps(receipt)


def test_relative_operator_output_keeps_auth_and_cache_paths_valid(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ex, ctx, finding, runner = setup(tmp_path, output_dir=Path("results"))
    result = ex.run_composable(
        ctx, finding, {"impersonate": "victim", "target_host": "target.example.test"}
    )
    assert result.complete
    auth_call = next(call for call in runner.calls if call[0] == "auth")
    assert Path(auth_call[1][auth_call[1].index("-pfx") + 1]).is_absolute()
    assert not list((tmp_path / "results").glob("esc7-pending-*"))


@pytest.mark.parametrize(
    "stage", ["request", "issue", "retrieve", "auth", "access", "wrong_identity"]
)
def test_failed_stage_never_completes_and_cleans_created_material(tmp_path, stage):
    ex, ctx, finding, _ = setup(tmp_path, fail=stage)
    receipt = ex.run(ctx, finding, {"impersonate": "victim", "target_host": "target.example.test"})
    assert receipt["complete"] is False
    assert not list(tmp_path.glob("esc7-pending-*"))
    assert not list(tmp_path.glob("*.key"))
    if stage != "request":
        assert receipt["mutation"]["rollback"]["verified"] is True


@pytest.mark.parametrize("stage", ["request", "issue", "retrieve", "auth"])
def test_interruption_recovers_private_key_and_other_outputs(tmp_path, stage):
    ex, ctx, finding, _ = setup(tmp_path, interrupt=stage)
    (tmp_path / "unrelated.key").write_text("unrelated")
    with pytest.raises(KeyboardInterrupt):
        ex.run(ctx, finding, {"impersonate": "victim", "target_host": "target.example.test"})
    assert not list(tmp_path.glob("esc7-pending-*"))
    assert (tmp_path / "unrelated.key").read_text() == "unrelated"
