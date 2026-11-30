"""PKI object inventory reads the forest Configuration partition safely."""
import json

from purplesploit.validation.adcs_pki_inventory import parse_pki_objects, run_pki_inventory
from purplesploit.validation.cli import main
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, ExecutorContext, RunResult,
)


CONFIG_DN = "CN=Configuration,DC=forest,DC=example"
BASE = "CN=Public Key Services,CN=Services," + CONFIG_DN
SECRET = "private-test-password"
ROOT = "dn:\nconfigurationNamingContext: " + CONFIG_DN + "\n\n"
OBJECTS = (
    "LDAP dc 389 DC [+] Response for object: " + BASE + "\n"
    "LDAP dc 389 DC cn Public Key Services\n"
    "LDAP dc 389 DC [+] Response for object: CN=Example CA,CN=Enrollment Services," + BASE + "\n"
    "LDAP dc 389 DC cn Example CA\n"
    "LDAP dc 389 DC dNSHostName ca.forest.example\n"
)


class Runner:
    def __init__(self, root=ROOT, objects=OBJECTS, query_code=0):
        self.root, self.objects, self.query_code = root, objects, query_code
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append((list(argv), env))
        if argv[0] == "ldapsearch":
            return RunResult(0, stdout=self.root)
        if argv[0] == "nxc":
            return RunResult(self.query_code, stdout=self.objects)
        raise AssertionError(argv)


def _run(tmp_path, runner, *, authorized=True, nt_hash=None):
    cfg = ValidationConfig(domain="child.forest.example", dc_ip="198.51.100.10",
                           username="operator", password=None if nt_hash else SECRET,
                           nt_hash=nt_hash, output_dir=tmp_path,
                           authorized=authorized)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(authorized), tmp_path)
    return run_pki_inventory(ctx)


def test_inventory_uses_rootdse_forest_base_and_reports_public_objects(tmp_path):
    runner = Runner()
    report = _run(tmp_path, runner)
    assert report["status"] == "complete" and report["object_count"] == 2
    assert report["configuration_naming_context"] == CONFIG_DN
    assert report["pki_base_dn"] == BASE
    assert report["objects"][1]["dns_host_name"] == "ca.forest.example"
    assert runner.calls[0][0][0] == "ldapsearch"
    assert runner.calls[1][0][runner.calls[1][0].index("--base-dn") + 1] == BASE
    assert runner.calls[1][1]["NXC_PATH"]
    assert SECRET not in json.dumps(report)


def test_inventory_accepts_hash_auth_without_exposing_it(tmp_path):
    secret = "a" * 32
    runner = Runner()
    report = _run(tmp_path, runner, nt_hash=secret)
    assert report["status"] == "complete"
    assert "-H" in runner.calls[1][0]
    assert secret not in json.dumps(report)


def test_inventory_fails_closed_on_unknown_root_or_partial_query(tmp_path):
    runner = Runner(root="dn:\n\n")
    assert _run(tmp_path, runner)["reason"] == "configuration_naming_context_unavailable"
    assert len(runner.calls) == 1
    runner = Runner(objects="LDAP dc 389 DC [+] No result\n")
    assert _run(tmp_path, runner)["reason"] == "pki_response_incomplete"
    runner = Runner(query_code=1)
    assert _run(tmp_path, runner)["reason"] == "pki_query_failed"


def test_inventory_rejects_out_of_scope_or_duplicate_object():
    outside = OBJECTS + "LDAP dc 389 DC [+] Response for object: CN=Other,DC=outside\n"
    assert parse_pki_objects(outside, BASE) is None
    duplicate = OBJECTS + "LDAP dc 389 DC [+] Response for object: " + BASE + "\n"
    assert parse_pki_objects(duplicate, BASE) is None


def test_inventory_authorization_gate_precedes_tools(tmp_path):
    runner = Runner()
    assert _run(tmp_path, runner, authorized=False)["reason"] == "authorization_denied"
    assert not runner.calls


def test_operator_cli_writes_public_result(tmp_path, monkeypatch, capsys):
    runner = Runner()
    monkeypatch.setattr("purplesploit.validation.cli.SubprocessRunner", lambda **_: runner)
    code = main(["adcs-pki-inventory", "--domain", "child.forest.example",
                 "--dc-ip", "198.51.100.10", "--user", "operator",
                 "--password", SECRET, "--output", str(tmp_path)])
    assert code == 0
    printed = capsys.readouterr().out
    assert SECRET not in printed
    assert json.loads(printed)["object_count"] == 2
    saved = tmp_path / "adcs-pki-inventory.json"
    assert saved.is_file() and SECRET not in saved.read_text()
