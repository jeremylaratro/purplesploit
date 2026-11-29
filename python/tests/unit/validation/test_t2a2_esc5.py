"""ESC5 NTAuth DACL control requires a new ACE and verified removal."""
import json

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import ExecutorContext, RunResult, AuthorizedLabProvider
from purplesploit.validation.findings import NormalizedFinding


DN = ("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,"
      "CN=Configuration,DC=essos,DC=local")
SECRET = "fixture-password-sentinel"


class ACLRunner:
    def __init__(self, *, control=True, apply=True):
        self.control, self.apply = control, apply
        self.granted = False
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(argv)
        if "get" in argv:
            entries = ["nTSecurityDescriptor.ACL.0.Trustee: Enterprise Admins",
                       "nTSecurityDescriptor.ACL.0.Right: GENERIC_ALL"]
            if self.control:
                entries += ["nTSecurityDescriptor.ACL.1.Trustee: khal.drogo",
                            "nTSecurityDescriptor.ACL.1.Right: GENERIC_ALL"]
            if self.granted:
                entries += ["nTSecurityDescriptor.ACL.2.Trustee: jorah.mormont",
                            "nTSecurityDescriptor.ACL.2.Right: GENERIC_ALL"]
            return RunResult(0, stdout="distinguishedName: " + DN + "\n" + "\n".join(entries))
        if "add" in argv:
            if self.apply:
                self.granted = True
            return RunResult(0, stdout="[+] GenericAll granted")
        if "remove" in argv:
            self.granted = False
            return RunResult(0, stdout="[+] GenericAll removed")
        raise AssertionError(argv)


def _run(tmp_path, runner):
    cfg = ValidationConfig(domain="essos.local", dc_ip="192.168.56.12",
                           username="khal.drogo", password=SECRET, output_dir=tmp_path)
    ctx = ExecutorContext(cfg, runner=runner, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    finding = NormalizedFinding(source={}, finding_id="esc5-fixture", host=DN,
                                technique="ADCS-ESC5", technique_class="adcs")
    return get_executor("ADCS-ESC5").run(ctx, finding,
           {"pki_object_dn": DN, "trustee": "jorah.mormont"})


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
