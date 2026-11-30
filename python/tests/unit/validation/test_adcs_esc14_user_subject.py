"""ESC14 user subject route binds ModifyDN, certificate, identity and rollback."""
import json
import os
from pathlib import Path

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation import autopwn
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_CCACHE, AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding

from .test_adcs_esc14_subject import MAPPINGS, Runner, _pfx
from .test_autopwn import DC, HOST, EXEC_SECRET, Verdict, exec_cfg


PARENT = "CN=Users,DC=example,DC=test"
GUID = "d75ff5c0-7215-45b9-9506-bb9209384f08"


class UserRunner(Runner):
    def __init__(self, *, foreign=False, corrupt_name=False, changed_baseline=False,
                 **kwargs):
        super().__init__(**kwargs)
        self.cn = "victim"
        self.name = "other" if corrupt_name else self.cn
        self.dn = "CN=" + self.cn + "," + PARENT
        self.guid = GUID
        self.foreign_rename = foreign
        self.changed_baseline = changed_baseline
        self.user_reads = 0

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        if argv[0] == "bloodyAD":
            if "get" in argv:
                if argv[-1] == "target":
                    return RunResult(0, json.dumps([{
                        "distinguishedName": "CN=target," + PARENT,
                        "sAMAccountName": "target", "objectClass": ["top", "person", "user"],
                        "altSecurityIdentities": self.mappings,
                    }]))
                self.user_reads += 1
                if self.changed_baseline and self.user_reads == 2:
                    self.cn = self.name = "foreign"
                    self.dn = "CN=foreign," + PARENT
                return RunResult(0, json.dumps([{
                    "distinguishedName": self.dn, "sAMAccountName": "victim",
                    "objectClass": ["top", "person", "user"],
                    "cn": self.cn, "name": self.name, "objectGUID": self.guid,
                }]))
            if "set" in argv:
                self.set_calls += 1
                assert "distinguishedName" in argv
                assert argv[argv.index("object") + 1] == self.dn
                new_dn = argv[argv.index("-v") + 1]
                self.cn = self.name = new_dn.split(",", 1)[0][3:]
                self.dn = new_dn
                if self.foreign_rename and self.set_calls == 1:
                    self.cn = self.name = "foreign"
                    self.dn = "CN=foreign," + PARENT
                return RunResult(0, "renamed")
        return super().run(argv, env=env, timeout=timeout, cwd=cwd, input_data=input_data)


def _run(tmp_path, scenario, runner, *, retain=False, username="victim", nt_hash=None):
    edge = get_executor("ADCS-ESC14-" + scenario + "-USER")
    cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                           username=username, password=None if nt_hash else "fixture-password",
                           nt_hash=nt_hash, output_dir=tmp_path, retain_access=retain)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="esc14-user-subject-test", host="198.51.100.20",
        technique=edge.technique, technique_class=edge.technique_class, entity={},
        _overrides={"ca_host": "198.51.100.20", "ca": "Example-CA",
                    "template": "UserNoSID", "target_account": "target",
                    "mapping_subject": "", "reauth_target": "198.51.100.10"})
    receipt = edge.run(ctx, finding)
    return edge, ctx, finding, receipt


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_user_route_proves_target_and_restores_exact_identity(tmp_path, scenario):
    runner = UserRunner(mappings=[MAPPINGS[scenario]])
    edge, ctx, finding, receipt = _run(tmp_path, scenario, runner)
    assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
    assert runner.cn == runner.name == "victim"
    assert runner.dn == "CN=victim," + PARENT and runner.guid == GUID
    assert runner.set_calls == 2 and runner.mappings == [MAPPINGS[scenario]]
    assert "set_esc14_subject_user_cn" in {step["name"] for step in receipt["steps"]}
    assert "restore_esc14_subject_user_cn" in {step["name"] for step in receipt["steps"]}
    caps = edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)
    assert len(caps) == 1 and caps[0].channel == CAP_CCACHE
    assert caps[0].principal == "target@example.test"
    assert "fixture-password" not in json.dumps(receipt)
    assert not list(tmp_path.glob(".esc14-subject-*/*.pfx"))


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_user_route_rejects_unusable_inputs_before_rename(tmp_path, scenario):
    for mappings in ([], [MAPPINGS[scenario], MAPPINGS[scenario]]):
        runner = UserRunner(mappings=mappings)
        _, _, _, receipt = _run(tmp_path, scenario, runner)
        assert not receipt["complete"] and runner.set_calls == 0
    runner = UserRunner(mappings=[MAPPINGS[scenario]])
    _, _, _, receipt = _run(tmp_path, scenario, runner, username="victim$")
    assert "user_credential_required" in receipt["errors"] and runner.set_calls == 0
    runner = UserRunner(mappings=[MAPPINGS[scenario]], corrupt_name=True)
    _, _, _, receipt = _run(tmp_path, scenario, runner)
    assert "user_cn_unreadable_or_unsafe" in receipt["errors"] and runner.set_calls == 0
    runner = UserRunner(mappings=[MAPPINGS[scenario]])
    runner.dn = "CN=victim,OU=otherDC=example,DC=test"
    _, _, _, receipt = _run(tmp_path, scenario, runner)
    assert "user_cn_unreadable_or_unsafe" in receipt["errors"] and runner.set_calls == 0


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_user_route_refuses_changed_baseline_and_foreign_rename(tmp_path, scenario):
    runner = UserRunner(mappings=[MAPPINGS[scenario]], changed_baseline=True)
    _, _, _, receipt = _run(tmp_path, scenario, runner)
    assert not receipt["complete"] and runner.set_calls == 0
    assert "esc14_subject_baseline_changed" in receipt["errors"]
    runner = UserRunner(mappings=[MAPPINGS[scenario]], foreign=True)
    edge, ctx, finding, receipt = _run(tmp_path, scenario, runner)
    assert not receipt["complete"] and receipt["mutation"]["dirty"]
    assert runner.cn == "foreign" and runner.set_calls == 1
    assert "esc14_subject_user_rename_restore_unverified" in receipt["errors"]
    assert not edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_user_route_requires_exact_certificate_and_target_auth(tmp_path, scenario):
    for pfx in (_pfx(subject="wrong"), _pfx(upn=True), _pfx(sid=True)):
        runner = UserRunner(pfx=pfx, mappings=[MAPPINGS[scenario]])
        _, _, _, receipt = _run(tmp_path, scenario, runner)
        assert not receipt["complete"] and runner.dn == "CN=victim," + PARENT
        assert "esc14_subject_certificate_unavailable" in receipt["errors"]
    runner = UserRunner(mappings=[MAPPINGS[scenario]], login="wrong")
    _, _, _, receipt = _run(tmp_path, scenario, runner)
    assert not receipt["complete"] and "esc14_subject_pkinit_failed" in receipt["errors"]
    runner = UserRunner(mappings=[MAPPINGS[scenario]], smb_login="wrong")
    _, _, _, receipt = _run(tmp_path, scenario, runner)
    assert not receipt["complete"] and "esc14_subject_target_login_failed" in receipt["errors"]


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_user_route_interrupt_restores_and_retention_keeps_bearers(tmp_path, scenario):
    runner = UserRunner(mappings=[MAPPINGS[scenario]], interrupt=True)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, scenario, runner)
    assert runner.dn == "CN=victim," + PARENT and runner.set_calls == 2
    runner = UserRunner(mappings=[MAPPINGS[scenario]])
    _, ctx, _, receipt = _run(tmp_path, scenario, runner, retain=True)
    assert receipt["complete"] and receipt["mutation"]["retained"]
    assert runner.dn == "CN=victim," + PARENT
    entries = CredentialStore.from_config(ctx.config).load()
    assert {item["secret_type"] for item in entries} == {"pfx", "ccache"}


def test_user_route_accepts_selected_hash_and_uses_bloodyad_auth(tmp_path):
    nt_hash = "a" * 32
    runner = UserRunner(mappings=[MAPPINGS["D"]])
    edge, ctx, finding, receipt = _run(tmp_path, "D", runner, nt_hash=nt_hash)
    assert receipt["complete"] and runner.dn == "CN=victim," + PARENT
    assert nt_hash not in json.dumps(receipt)
    assert edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)


@pytest.mark.parametrize("scenario", ["C", "D"])
def test_user_route_ticket_rescans_as_target_and_feeds_dcsync(tmp_path, scenario):
    source = UserRunner(mappings=[MAPPINGS[scenario]])
    scanned = []

    class Combined:
        def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
            if argv[0] == "impacket-secretsdump":
                assert "-k" in argv and "-no-pass" in argv
                assert argv[-1].endswith("/target@" + DC)
                assert (env or os.environ).get("KRB5CCNAME")
                return RunResult(0, stdout=(
                    "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:"
                    "0123456789abcdef0123456789abcdef:::"))
            return source.run(argv, env=env, timeout=timeout, cwd=cwd,
                              input_data=input_data)

    def discover(ctx, hosts):
        scanned.append(ctx.config.username)
        assert set(hosts) == {DC, HOST}
        if ctx.config.username == "victim":
            return [Verdict("ADCS-ESC14-" + scenario + "-USER", HOST)]
        if ctx.config.username == "target":
            assert os.environ.get("KRB5CCNAME")
            return [Verdict("DCSYNC", DC)]
        raise AssertionError(ctx.config.username)

    cfg = exec_cfg(tmp_path, domain="example.test", username="victim")
    report = autopwn.execute(
        cfg, scope=[f"{DC},{HOST}"], runner=Combined(), discover=discover,
        dangerous=True, warn_fn=lambda message: None, max_hops=2,
        params={"ADCS-ESC14-" + scenario + "-USER": {
            "ca": "Example-CA", "template": "UserNoSID",
            "target_account": "target", "reauth_target": DC}},
    )
    assert report["status"] == "goal_reached", report["executed_path"]
    assert scanned == ["victim", "target"]
    assert [hop["technique"] for hop in report["executed_path"]] == [
        "ADCS-ESC14-" + scenario + "-USER", "DCSYNC"]
    assert report["executed_path"][0]["rollback"] == "verified"
    public = json.dumps(report) + "".join(
        path.read_text() for path in tmp_path.glob("autopwn-*.jsonl"))
    assert EXEC_SECRET not in public and "private ticket" not in public
