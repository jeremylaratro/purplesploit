"""Operator-facing ESC7 CA-officer assignment and cleanup contract."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation import discovery
from purplesploit.validation.executors import get_executor, is_implemented
from purplesploit.validation.executors.adcs_esc7_officer import _ca_role_members
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider,
    CommandRunner,
    Credential,
    ExecutorContext,
    RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import PROBE_REGISTRY, ProbeResult, get_probe


CA = "EXAMPLE-CA"
USER = "officer"
HASH = "b" * 32


def ca_listing(officer=False):
    members = "EXAMPLE\\Administrators\n"
    if officer:
        members += "                                          EXAMPLE\\officer\n"
    return (
        "Certificate Authorities\n"
        "  0\n"
        "    CA Name                             : EXAMPLE-CA\n"
        "    Permissions\n"
        "      Access Rights\n"
        "        ManageCa                        : EXAMPLE\\Administrators\n"
        "        ManageCertificates              : "
        + members
        + "        Enroll                          : EXAMPLE\\Authenticated Users\n"
        "Certificate Templates\n"
    )


class OfficerRunner(CommandRunner):
    def __init__(self, fail=None, interrupt=None, preexisting=False):
        self.fail = fail
        self.interrupt = interrupt
        self.officer = preexisting
        self.calls = []
        self.ctx = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        name = (
            "find"
            if argv[:2] == ["certipy-ad", "find"]
            else "add"
            if "-add-officer" in argv
            else "remove"
            if "-remove-officer" in argv
            else "request"
            if "-template" in argv
            else "issue"
            if "-issue-request" in argv
            else "retrieve"
            if "-retrieve" in argv
            else "auth"
            if argv[:2] == ["certipy-ad", "auth"]
            else "access"
        )
        self.calls.append(name)
        if name == "find":
            if self.fail == "baseline" and len(self.calls) == 1:
                return RunResult(0, stdout="no selected CA")
            if self.fail == "readback" and self.officer:
                return RunResult(0, stdout="ambiguous CA")
            return RunResult(0, stdout=ca_listing(self.officer))
        if self.interrupt == name:
            if name == "add":
                self.officer = True
            raise KeyboardInterrupt("interrupted private tool output")
        if name == "add":
            assert self.ctx._pending_teardown is not None
            if self.fail == name:
                return RunResult(1, stdout="write denied")
            self.officer = True
            return RunResult(0, stdout="Successfully added officer 'officer' on 'EXAMPLE-CA'")
        if name == "remove":
            if self.fail == name:
                return RunResult(1, stdout="remove denied")
            self.officer = False
            return RunResult(0, stdout="Successfully removed officer 'officer' on 'EXAMPLE-CA'")
        if name == "request":
            if self.fail == name:
                return RunResult(1, stdout="request refused")
            (Path(cwd) / "42.key").write_text("private key")
            return RunResult(
                0,
                stdout="Request ID is 42\nGot error while requesting certificate: denied\nWrote private key to '42.key'",
            )
        if name == "issue":
            return RunResult(0, stdout="Successfully issued certificate request ID 42")
        if name == "retrieve":
            (Path(cwd) / "victim.pfx").write_text("private PFX")
            return RunResult(
                0,
                stdout="Loaded private key from '42.key'\nWrote certificate and private key to 'victim.pfx'",
            )
        if name == "auth":
            (Path(cwd) / "victim.ccache").write_text("private ticket")
            return RunResult(
                0,
                stdout=f"Got TGT\nSaved credential cache to 'victim.ccache'\nGot hash for 'victim@example.test': {HASH}:{HASH}",
            )
        assert env and Path(env["KRB5CCNAME"]).is_file()
        return RunResult(0, stdout="SMB host.example.test [+] victim (Pwn3d!)")


def setup(tmp_path, **runner_kwargs):
    runner = OfficerRunner(**runner_kwargs)
    cfg = ValidationConfig(
        domain="example.test",
        dc_ip="192.0.2.1",
        username=USER,
        password="synthetic-private-password",
        host_aliases={"ca.example.test": {"host_id": "ca01"}},
    )
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    runner.ctx = ctx
    finding = NormalizedFinding(
        source={},
        finding_id="officer",
        host="ca.example.test",
        technique="ADCS-ESC7-OFFICER",
        technique_class="adcs",
        entity={"ca": CA, "ca_host": "ca.example.test", "template": "SubCA"},
    )
    return get_executor(finding.technique), ctx, finding, runner


def run(ex, ctx, finding):
    return ex.run_composable(
        ctx, finding, {"impersonate": "victim", "target_host": "host.example.test"}
    )


def test_parser_binds_exact_ca_and_wrapped_members():
    output = ca_listing(True).replace(
        "Certificate Templates",
        "    CA Name                             : OTHER-CA\n"
        "        ManageCertificates              : OTHER\\someone\n"
        "Certificate Templates",
    )
    assert _ca_role_members(output, CA, "ManageCertificates") == {
        "EXAMPLE\\Administrators",
        "EXAMPLE\\officer",
    }
    assert _ca_role_members(output, "missing", "ManageCertificates") is None
    assert _ca_role_members(ca_listing() + ca_listing(), CA, "ManageCertificates") is None


def test_operator_cli_registry_and_typed_credential(tmp_path):
    ex, ctx, finding, runner = setup(tmp_path)
    assert is_implemented(finding.technique)
    assert finding.technique in PROBE_REGISTRY
    assert ex.plan(
        ctx, finding, {"impersonate": "victim", "target_host": "host.example.test"}
    ).mutating
    result = run(ex, ctx, finding)
    assert result.complete
    assert result.receipt["mutation"]["rollback"]["verified"] is True
    assert result.receipt["terminal_fact"]["officer_assigned"] is True
    assert runner.officer is False
    assert [name for name in runner.calls if name in {"add", "remove"}] == ["add", "remove"]
    assert len([cap for cap in result.capabilities if isinstance(cap, Credential)]) == 1
    assert not list(tmp_path.glob("esc7-pending-*"))
    assert HASH not in json.dumps(result.receipt)
    assert "synthetic-private-password" not in json.dumps(result.receipt)


def test_probe_requires_selected_ca_and_does_not_skip_group_derived_right(tmp_path):
    ex, ctx, finding, runner = setup(tmp_path)
    result = get_probe(ex.technique).check(ctx, finding)
    assert result.viable and result.unknown
    runner.officer = True
    result = get_probe(ex.technique).check(ctx, finding)
    assert not result.viable and not result.unknown


def test_probe_confirms_direct_manager_right(tmp_path):
    ex, ctx, finding, runner = setup(tmp_path)
    original_run = runner.run

    def run_with_manager(argv, **kwargs):
        result = original_run(argv, **kwargs)
        if argv[:2] == ["certipy-ad", "find"]:
            result.stdout = result.stdout.replace(
                "ManageCa                        : EXAMPLE\\Administrators",
                "ManageCa                        : EXAMPLE\\Administrators\n"
                "                                          EXAMPLE\\officer",
            )
        return result

    runner.run = run_with_manager
    result = get_probe(ex.technique).check(ctx, finding)
    assert result.viable and not result.unknown
    assert result.evidence == {"manage_ca_direct": True, "officer_present": False}


def test_operator_params_reach_discovery_probe_without_public_entity(tmp_path, monkeypatch):
    ex, ctx, finding, runner = setup(tmp_path)
    original_run = runner.run

    def run_with_manager(argv, **kwargs):
        result = original_run(argv, **kwargs)
        if argv[:2] == ["certipy-ad", "find"]:
            result.stdout = result.stdout.replace(
                "ManageCa                        : EXAMPLE\\Administrators",
                "ManageCa                        : EXAMPLE\\Administrators\n"
                "                                          EXAMPLE\\officer",
            )
        return result

    runner.run = run_with_manager
    monkeypatch.setattr(discovery, "recon", lambda _: discovery._Recon(None, None, False, True, False))
    monkeypatch.setattr(
        discovery.probes_mod,
        "run_probes",
        lambda probe_ctx, findings: [
            get_probe(ex.technique).check(probe_ctx, item)
            if item.technique == ex.technique
            else ProbeResult(False, "not under test")
            for item in findings
        ],
    )
    params = {ex.technique: {
        "ca": CA, "ca_host": finding.host, "impersonate": "victim",
        "target_host": "host.example.test", "template": "SubCA",
    }}
    selected = next(item for item in discovery.candidate_findings(
        ctx.config, [finding.host], params=params, route_by_params=True
    ) if item.technique == ex.technique)
    assert selected.entity == {}
    assert selected._overrides["ca"] == CA
    verdict = next(item for item in discovery.build_verdicts(
        ctx, [finding.host], allow_destructive=True, params=params, route_by_params=True
    ) if item.technique == ex.technique)
    assert verdict.viable and not verdict.unknown
    assert verdict.eligible_for_autoexploit
    assert "EXAMPLE-CA" not in str(verdict.to_dict())


@pytest.mark.parametrize("mode", ["baseline", "preexisting"])
def test_never_changes_existing_or_unreadable_role(tmp_path, mode):
    ex, ctx, finding, runner = setup(
        tmp_path,
        fail="baseline" if mode == "baseline" else None,
        preexisting=mode == "preexisting",
    )
    result = run(ex, ctx, finding)
    assert not result.complete
    assert "add" not in runner.calls and "remove" not in runner.calls
    assert runner.officer == (mode == "preexisting")


@pytest.mark.parametrize("fail", ["add", "readback", "request", "remove"])
def test_failed_stage_does_not_leave_unverified_success(tmp_path, fail):
    ex, ctx, finding, runner = setup(tmp_path, fail=fail)
    result = run(ex, ctx, finding)
    assert not result.complete
    if fail != "remove":
        assert runner.officer is False
    else:
        assert result.receipt["mutation"]["rollback"]["verified"] is False
    assert not list(tmp_path.glob("esc7-pending-*"))


def test_interrupted_role_write_triggers_readback_and_teardown(tmp_path):
    ex, ctx, finding, runner = setup(tmp_path, interrupt="add")
    with pytest.raises(KeyboardInterrupt):
        run(ex, ctx, finding)
    assert runner.officer is False
    assert "remove" in runner.calls
