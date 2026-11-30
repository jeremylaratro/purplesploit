"""Forest CA information uses the directory's complete multivalued attributes."""
import json

from purplesploit.validation.adcs_ca_info import parse_ca_objects, run_ca_info
from purplesploit.validation.cli import main
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, ExecutorContext, RunResult,
)


CONFIG_DN = "CN=Configuration,DC=forest,DC=example"
BASE = "CN=Enrollment Services,CN=Public Key Services,CN=Services," + CONFIG_DN
SECRET = "private-test-password"
ROOT = "dn:\nconfigurationNamingContext: " + CONFIG_DN + "\n\n"
CA = {"distinguishedName": "CN=Example CA," + BASE,
      "cn": "Example CA", "dNSHostName": "ca.forest.example",
      "objectClass": ["top", "pKIEnrollmentService"],
      "certificateTemplates": ["Computer", "User", "WebServer"], "flags": "10"}


class Runner:
    def __init__(self, *, root=ROOT, objects=None, query_code=0):
        self.root = root
        self.objects = json.dumps([CA] if objects is None else objects)
        self.query_code = query_code
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append(list(argv))
        if argv[0] == "ldapsearch":
            return RunResult(0, stdout=self.root)
        if argv[0] == "bloodyAD":
            return RunResult(self.query_code, stdout=self.objects)
        raise AssertionError(argv)


def _run(tmp_path, runner, *, authorized=True, nt_hash=None):
    cfg = ValidationConfig(domain="child.forest.example", dc_ip="198.51.100.10",
                           username="operator", password=None if nt_hash else SECRET,
                           nt_hash=nt_hash, output_dir=tmp_path, authorized=authorized)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(authorized), tmp_path)
    return run_ca_info(ctx)


def test_ca_info_reads_forest_base_and_every_published_template(tmp_path):
    runner = Runner()
    report = _run(tmp_path, runner)
    assert report["status"] == "complete" and report["ca_count"] == 1
    assert report["enrollment_services_dn"] == BASE
    assert report["published_template_refs"] == 3
    assert report["certificate_authorities"][0]["published_templates"] == [
        "Computer", "User", "WebServer"]
    assert report["certificate_authorities"][0]["flags"] == 10
    assert runner.calls[1][runner.calls[1].index("--base") + 1] == BASE
    assert runner.calls[1][runner.calls[1].index("--filter") + 1] == (
        "(objectClass=pKIEnrollmentService)")
    assert SECRET not in json.dumps(report)


def test_ca_info_accepts_hash_and_empty_ca_forest(tmp_path):
    nt_hash = "a" * 32
    runner = Runner(objects=[])
    report = _run(tmp_path, runner, nt_hash=nt_hash)
    assert report["status"] == "complete" and report["ca_count"] == 0
    assert runner.calls[1][runner.calls[1].index("-p") + 1] == nt_hash
    assert nt_hash not in json.dumps(report)


def test_ca_info_rejects_untrusted_or_incomplete_directory_rows():
    wrong = {**CA, "distinguishedName": "CN=Example CA,DC=outside"}
    assert parse_ca_objects(json.dumps([wrong]), BASE) is None
    wrong = {**CA, "objectClass": ["top"]}
    assert parse_ca_objects(json.dumps([wrong]), BASE) is None
    wrong = {**CA, "certificateTemplates": "User"}
    assert parse_ca_objects(json.dumps([wrong]), BASE) is None
    wrong = {**CA, "certificateTemplates": ["User", "user"]}
    assert parse_ca_objects(json.dumps([wrong]), BASE) is None
    assert parse_ca_objects("not-json", BASE) is None


def test_ca_info_fails_closed_on_root_or_query_error(tmp_path):
    runner = Runner(root="dn:\n\n")
    assert _run(tmp_path, runner)["reason"] == "configuration_naming_context_unavailable"
    assert len(runner.calls) == 1
    runner = Runner(query_code=1)
    assert _run(tmp_path, runner)["reason"] == "ca_query_failed"


def test_ca_info_authorization_precedes_queries(tmp_path):
    runner = Runner()
    assert _run(tmp_path, runner, authorized=False)["reason"] == "authorization_denied"
    assert not runner.calls


def test_operator_command_writes_public_report(tmp_path, monkeypatch, capsys):
    runner = Runner()
    monkeypatch.setattr("purplesploit.validation.cli.SubprocessRunner", lambda **_: runner)
    code = main(["adcs-ca-info", "--domain", "child.forest.example",
                 "--dc-ip", "198.51.100.10", "--user", "operator",
                 "--password", SECRET, "--output", str(tmp_path)])
    assert code == 0
    printed = capsys.readouterr().out
    assert SECRET not in printed
    assert json.loads(printed)["published_template_refs"] == 3
    saved = tmp_path / "adcs-ca-info.json"
    assert saved.is_file() and SECRET not in saved.read_text()
