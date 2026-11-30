"""ESC5 CA-computer selector must bind the published CA before any ACL write."""
import json

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, CAP_CONTROL, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import ADCSESC5CAComputerProbe


CA_HOST = "ca.example.test"
CA_NAME = "Example-CA"
COMPUTER_DN = "CN=CA,OU=Servers,DC=example,DC=test"
CA_DN = ("CN=Example-CA,CN=Enrollment Services,CN=Public Key Services,"
         "CN=Services,CN=Configuration,DC=example,DC=test")
GUID = "df34dfc6-25a9-4d8a-ae0c-6b0ad2669547"


class Runner:
    def __init__(self, *, ca_host=CA_HOST, computer_host=CA_HOST,
                 control=True, restore=True, duplicate_ca=False,
                 operator_right="WRITE_DACL"):
        self.ca_host = ca_host
        self.computer_host = computer_host
        self.control = control
        self.restore = restore
        self.duplicate_ca = duplicate_ca
        self.operator_right = operator_right
        self.granted = False
        self.writes = 0

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        if argv[0] == "ldapsearch":
            return RunResult(0, "configurationNamingContext: "
                             "CN=Configuration,DC=example,DC=test\n")
        if argv[0] == "bloodyAD" and "search" in argv:
            base = argv[argv.index("--base") + 1]
            if base.startswith("CN=Enrollment Services"):
                cas = [{
                    "distinguishedName": CA_DN, "cn": CA_NAME,
                    "objectClass": ["top", "pKIEnrollmentService"],
                    "dNSHostName": self.ca_host,
                    "certificateTemplates": ["User"], "flags": "0",
                }]
                if self.duplicate_ca:
                    cas.append({**cas[0], "cn": "Other-CA",
                                "distinguishedName": CA_DN.replace("Example-CA", "Other-CA")})
                return RunResult(0, json.dumps(cas))
            return RunResult(0, json.dumps([{
                "distinguishedName": COMPUTER_DN,
                "sAMAccountName": "CA$", "dNSHostName": self.computer_host,
                "objectClass": ["top", "computer"], "objectGUID": GUID,
            }]))
        if argv[0] == "bloodyAD" and "get" in argv:
            entries = ["distinguishedName: " + COMPUTER_DN,
                       "nTSecurityDescriptor.ACL.0.Trustee: Domain Admins",
                       "nTSecurityDescriptor.ACL.0.Right: GENERIC_ALL"]
            if self.control:
                entries += ["nTSecurityDescriptor.ACL.1.Trustee: operator",
                            "nTSecurityDescriptor.ACL.1.Right: " + self.operator_right]
            if self.granted:
                entries += ["nTSecurityDescriptor.ACL.2.Trustee: candidate",
                            "nTSecurityDescriptor.ACL.2.Right: GENERIC_ALL"]
            return RunResult(0, "\n".join(entries))
        if argv[0] == "bloodyAD" and "add" in argv:
            self.writes += 1
            assert argv[-2:] == [COMPUTER_DN, "candidate"]
            self.granted = True
            return RunResult(0, "granted")
        if argv[0] == "bloodyAD" and "remove" in argv:
            self.writes += 1
            if self.restore:
                self.granted = False
            return RunResult(0, "removed")
        raise AssertionError(argv)


def _ctx(tmp_path, runner, *, retain=False):
    cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                           username="operator", password="fixture-secret",
                           output_dir=tmp_path, retain_access=retain)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="ca-computer", host=CA_HOST,
        technique="ADCS-ESC5-CA-COMPUTER", technique_class="adcs", entity={},
        _overrides={"ca_host": CA_HOST, "ca": CA_NAME, "trustee": "candidate"})
    return ctx, finding


def test_ca_computer_acl_proof_restores_new_grant_and_binds_target(tmp_path):
    runner = Runner()
    ctx, finding = _ctx(tmp_path, runner)
    edge = get_executor(finding.technique)
    receipt = edge.run(ctx, finding)
    assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
    assert not runner.granted and runner.writes == 2
    assert receipt["target"]["host"] == CA_HOST
    assert [step["name"] for step in receipt["steps"][:2]] == [
        "bind_published_ca_host", "bind_ca_computer_object"]
    assert "fixture-secret" not in json.dumps(receipt)
    assert ADCSESC5CAComputerProbe().check(ctx, finding).viable


def test_ca_computer_unique_host_needs_no_ca_name(tmp_path):
    runner = Runner()
    ctx, finding = _ctx(tmp_path, runner)
    del finding._overrides["ca"]
    receipt = get_executor(finding.technique).run(ctx, finding)
    assert receipt["complete"] and not runner.granted
    assert ADCSESC5CAComputerProbe().check(ctx, finding).viable


def test_ca_computer_requires_selector_when_host_publishes_two_cas(tmp_path):
    runner = Runner(duplicate_ca=True)
    ctx, finding = _ctx(tmp_path, runner)
    del finding._overrides["ca"]
    receipt = get_executor(finding.technique).run(ctx, finding)
    assert not receipt["complete"] and runner.writes == 0
    assert not ADCSESC5CAComputerProbe().check(ctx, finding).viable
    finding._overrides["ca"] = CA_NAME
    receipt = get_executor(finding.technique).run(ctx, finding)
    assert receipt["complete"] and not runner.granted


def test_ca_computer_retention_produces_exact_host_control(tmp_path):
    runner = Runner()
    ctx, finding = _ctx(tmp_path, runner, retain=True)
    edge = get_executor(finding.technique)
    receipt = edge.run(ctx, finding)
    assert receipt["complete"] and receipt["mutation"]["retained"]
    assert runner.granted
    caps = edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)
    assert len(caps) == 1 and caps[0].channel == CAP_CONTROL
    assert caps[0].value.object == CA_HOST and caps[0].value.actor == "candidate"
    successor_cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                                     username="candidate", password="fixture-secret",
                                     output_dir=tmp_path)
    successor_ctx = ExecutorContext(successor_cfg, runner, AuthorizedLabProvider(True), tmp_path)
    successor = get_executor("GENERIC-ALL")
    successor_finding = NormalizedFinding(
        source={}, finding_id="ca-host-pivot", host=CA_HOST,
        technique="GENERIC-ALL", technique_class="acl", entity={},
        _overrides={"target": CA_HOST, "pivot": "rbcd"})
    assert successor.accepts_control(successor_ctx, successor_finding, caps[0])


def test_ca_computer_preflight_rejects_wrong_publication_or_computer(tmp_path):
    for runner in (Runner(ca_host="other.example.test"),
                   Runner(computer_host="other.example.test"),
                   Runner(control=False)):
        ctx, finding = _ctx(tmp_path, runner)
        receipt = get_executor(finding.technique).run(ctx, finding)
        assert not receipt["complete"] and runner.writes == 0
        assert not ADCSESC5CAComputerProbe().check(ctx, finding).viable


def test_ca_computer_probe_rejects_default_grant_when_it_already_exists(tmp_path):
    runner = Runner(operator_right="GENERIC_ALL")
    ctx, finding = _ctx(tmp_path, runner)
    del finding._overrides["trustee"]
    probe = ADCSESC5CAComputerProbe().check(ctx, finding)
    assert not probe.viable and not probe.unknown
    assert probe.evidence["new_ace_absent"] is False


def test_ca_computer_dirty_rollback_never_produces_control(tmp_path):
    runner = Runner(restore=False)
    ctx, finding = _ctx(tmp_path, runner)
    edge = get_executor(finding.technique)
    receipt = edge.run(ctx, finding)
    assert not receipt["complete"] and receipt["mutation"]["dirty"]
    assert not edge.produced(ctx, finding, edge._params(ctx, finding), ctx._last_artifact)
