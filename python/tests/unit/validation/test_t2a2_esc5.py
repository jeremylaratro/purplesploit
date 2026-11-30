"""ESC5 PKI object DACL control requires a new ACE and verified removal."""
import json

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.adcs_esc5 import _pki_dn
from purplesploit.validation.executors.base import ExecutorContext, RunResult, AuthorizedLabProvider
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import ADCSESC5Probe


DN = ("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,"
      "CN=Configuration,DC=example,DC=test")
SECRET = "fixture-password-sentinel"


class ACLRunner:
    def __init__(self, *, dn=DN, control=True, apply=True, restore=True,
                 operator_right="GENERIC_ALL", grantee="candidate"):
        self.control, self.apply, self.restore = control, apply, restore
        self.dn = dn
        self.operator_right = operator_right
        self.grantee = grantee
        self.granted = False
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(argv)
        if "get" in argv:
            entries = ["nTSecurityDescriptor.ACL.0.Trustee: Enterprise Admins",
                       "nTSecurityDescriptor.ACL.0.Right: GENERIC_ALL"]
            if self.control:
                entries += ["nTSecurityDescriptor.ACL.1.Trustee: operator",
                            "nTSecurityDescriptor.ACL.1.Right: " + self.operator_right]
            if self.granted:
                entries += ["nTSecurityDescriptor.ACL.2.Trustee: " + self.grantee,
                            "nTSecurityDescriptor.ACL.2.Right: GENERIC_ALL"]
            return RunResult(0, stdout="distinguishedName: " + self.dn + "\n" + "\n".join(entries))
        if "add" in argv:
            if self.apply:
                self.granted = True
            return RunResult(0, stdout="[+] GenericAll granted")
        if "remove" in argv:
            if self.restore:
                self.granted = False
            return RunResult(0, stdout="[+] GenericAll removed")
        raise AssertionError(argv)


def _run(tmp_path, runner, *, dn=DN, retain=False, trustee="candidate",
         return_context=False):
    cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                           username="operator", password=SECRET, output_dir=tmp_path,
                           retain_access=retain)
    ctx = ExecutorContext(cfg, runner=runner, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    finding = NormalizedFinding(source={}, finding_id="esc5-fixture", host=dn,
                                technique="ADCS-ESC5", technique_class="adcs")
    receipt = get_executor("ADCS-ESC5").run(ctx, finding,
           {"pki_object_dn": dn, "trustee": trustee})
    return (receipt, ctx, finding) if return_context else receipt


def test_esc5_proves_new_grant_then_removes_it(tmp_path):
    runner = ACLRunner()
    receipt = _run(tmp_path, runner)
    assert get_executor("ADCS-ESC5").verified_recipe is True
    assert receipt["complete"] and receipt["terminal_fact"]["ok"]
    assert receipt["mutation"]["rollback"]["verified"]
    assert not runner.granted
    assert [s["name"] for s in receipt["steps"]] == [
        "baseline_pki_dacl", "grant_pki_control", "pki_dacl_readback",
        "remove_pki_control", "pki_dacl_restore_readback"]
    assert SECRET not in json.dumps(receipt)


def test_esc5_requires_existing_control_and_real_readback(tmp_path):
    runner = ACLRunner(control=False)
    receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and len(runner.calls) == 1
    runner = ACLRunner(apply=False)
    receipt = _run(tmp_path, runner)
    assert not receipt["complete"] and not runner.granted
    assert receipt["terminal_fact"] is None


def test_esc5_accepts_other_pki_configuration_objects(tmp_path):
    for name in ("AIA", "Enrollment Services", "Certificate Templates", "CDP"):
        dn = f"CN={name},CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
        runner = ACLRunner(dn=dn)
        receipt = _run(tmp_path, runner, dn=dn)
        assert receipt["complete"] and receipt["mutation"]["rollback"]["verified"]
        assert not runner.granted


def test_esc5_object_selector_requires_pki_branch():
    assert _pki_dn(DN)
    assert _pki_dn("CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test")
    assert _pki_dn("CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test")
    assert _pki_dn("CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=forest,DC=test")
    assert not _pki_dn("CN=CA,CN=Services,CN=Configuration,DC=example,DC=test")
    assert not _pki_dn("CN=CA,CN=Users,DC=example,DC=test")
    assert not _pki_dn("CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=")


def test_esc5_failed_restore_never_reports_complete(tmp_path):
    runner = ACLRunner(restore=False)
    receipt = _run(tmp_path, runner)
    assert not receipt["complete"]
    assert receipt["mutation"]["dirty"]
    assert not receipt["mutation"]["rollback"]["verified"]
    assert runner.granted


def test_esc5_retention_keeps_proved_grant_and_control_capability(tmp_path):
    runner = ACLRunner()
    receipt, ctx, finding = _run(tmp_path, runner, retain=True,
                                 return_context=True)
    assert receipt["complete"] and receipt["mutation"]["retained"]
    assert not receipt["mutation"]["dirty"]
    assert not receipt["mutation"]["rollback"]["performed"]
    assert runner.granted
    assert not any("remove" in call for call in runner.calls)
    edge = get_executor("ADCS-ESC5")
    products = edge.produced(ctx, finding, edge._params(ctx, finding,
                             {"pki_object_dn": DN, "trustee": "candidate"}),
                             ctx._last_artifact)
    assert len(products) == 1 and products[0].principal == "candidate"
    assert SECRET not in json.dumps(receipt)


def test_esc5_retention_rescans_only_current_trustee(tmp_path):
    edge = get_executor("ADCS-ESC5")
    runner = ACLRunner(operator_right="WRITE_DACL", grantee="operator")
    receipt, ctx, _ = _run(tmp_path, runner, retain=True, trustee="operator",
                           return_context=True)
    assert receipt["complete"] and runner.granted
    assert edge.can_refresh_identity(ctx)
    assert edge.rescan_after_retained(ctx, receipt)
    other = dict(receipt)
    other["terminal_fact"] = dict(receipt["terminal_fact"], trustee="other")
    assert not edge.rescan_after_retained(ctx, other)
    ctx.config.use_kerberos_cache = True
    assert not edge.rescan_after_retained(ctx, receipt)


def test_esc5_retention_requires_positive_readback(tmp_path):
    runner = ACLRunner(apply=False)
    receipt = _run(tmp_path, runner, retain=True)
    assert not receipt["complete"]
    assert not receipt["mutation"].get("retained")
    assert not runner.granted


def test_esc5_discovery_uses_operator_selected_pki_object(tmp_path):
    aia = "CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
    runner = ACLRunner(dn=aia)
    cfg = ValidationConfig(domain="example.test", dc_ip="198.51.100.10",
                           username="operator", password=SECRET, output_dir=tmp_path)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    finding = NormalizedFinding(
        source={}, finding_id="aia-probe", host="198.51.100.10",
        technique="ADCS-ESC5", technique_class="adcs",
        _overrides={"pki_object_dn": aia, "trustee": "candidate"},
    )
    verdict = ADCSESC5Probe().check(ctx, finding)
    assert verdict.viable
    assert runner.calls[0][-1] == aia
