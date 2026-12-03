"""Hybrid discovery uses fixture enum output, never live aranum/network tools."""
import json
import signal
import subprocess
from pathlib import Path

import pytest

from purplesploit.validation import aranum_enum, cli, discovery, orchestrator
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.orchestrator import CliAranumRunner, ValidationOrchestrator
from purplesploit.validation.findings import map_finding


SECRET = "private-password-canary-9137"
HASH = "d91d8878abe60434c41b485a85c20101"
IP = "192.0.2.10"
INVENTORY = {"hosts": [{"ip": IP}], "entries": [
    {"ip": IP, "port": 445, "proto": "tcp", "service": "smb", "categories": ["smb"]},
    {"ip": IP, "port": 80, "proto": "tcp", "service": "http", "categories": ["http"]}]}
RAW = [
    {"host": IP, "rule_id": "promoted-relay-candidate", "service": "smb", "line": SECRET},
    {"host": IP, "port": 6379, "service": "redis", "severity": "critical",
     "rule_id": SECRET, "line": "observed exposure " + SECRET, "finding_id": HASH,
     "evidence_path": SECRET, "title": SECRET, "argv": ["-p", SECRET]},
]


def cfg(tmp_path, **kwargs):
    values = dict(domain="lab.example", dc_ip=IP, username="reader", password=SECRET,
                  output_dir=tmp_path, nmap_input=tmp_path / "scan.xml", tool_timeout_s=7,
                  aranum=True)
    values.update(kwargs)
    return ValidationConfig(**values)


def write_json(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


@pytest.fixture
def native(monkeypatch):
    verdict = discovery.TechniqueVerdict(
        technique="NTLM-RELAY", technique_class="relay", host=IP, viable=True,
        unknown=False, reason="native_viable", evidence={}, implemented=True,
        verified_recipe=True, mutating=True, destructive=False, missing_params=[],
        eligible_for_autoexploit=False)
    monkeypatch.setattr(discovery, "build_verdicts", lambda *args, **kwargs: [verdict])
    return verdict


class FakeProcesses:
    def __init__(self, monkeypatch, *, fail_stage=None, failure=None, findings=None):
        self.calls = []
        self.waits = []
        self.killed = []
        self.fail_stage = fail_stage
        self.failure = failure
        self.findings = findings
        monkeypatch.setattr(orchestrator.subprocess, "Popen", self.launch)
        monkeypatch.setattr(orchestrator.os, "killpg", lambda pid, sig: self.killed.append((pid, sig)))

    def launch(self, argv, **kwargs):
        assert kwargs == dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, start_new_session=True)
        if "auto-enum.sh" in Path(argv[1]).name or (len(argv) > 1 and argv[1] == "run"):
            stage = "auto"
        elif Path(argv[1]).name == "iterative-enum.sh":
            stage = "iterative"
        else:
            stage = "iterative_report" if "recursive-report" in argv[2] else "report"
        self.calls.append((stage, list(argv)))
        if stage in {"auto", "iterative"}:
            out = Path(argv[argv.index("-o") + 1])
        else:
            out = Path(argv[argv.index("-o") + 1] if "-o" in argv else argv[2])
        out.mkdir(parents=True, exist_ok=True)
        if stage in {"auto", "iterative"}:
            write_json(out / "inventory.json", INVENTORY)
        if stage == "iterative":
            listing = out / "smb" / f"{IP}_Docs_recursive_ls.txt"
            listing.parent.mkdir()
            listing.write_text(SECRET + "\n  654 blocks of size 1024. 321 blocks available\n")
            product = out / "http" / "source_products.tsv"
            product.parent.mkdir()
            product.write_text(f"http://{IP}:80/\t{SECRET}\tsource-regex:fixture\n")
        if stage in {"report", "iterative_report"}:
            rows = RAW + [RAW[1]] if stage == "report" else []
            path = out / "findings.json"
            if stage == self.fail_stage and self.failure in {"missing", "empty", "malformed", "schema"}:
                if self.failure != "missing":
                    path.write_text({"empty": "", "malformed": "{broken " + SECRET,
                                     "schema": '{"findings": [null]}' }[self.failure])
            else:
                write_json(path, {"findings": rows} if self.findings is None else self.findings)
        owner = self

        class Process:
            pid = 12345
            waited = False

            def wait(self, timeout):
                owner.waits.append(timeout)
                if stage == owner.fail_stage:
                    if owner.failure == "exit":
                        return 17
                    if owner.failure == "timeout" and not self.waited:
                        self.waited = True
                        raise subprocess.TimeoutExpired(argv, timeout, output=SECRET, stderr=HASH)
                return 0

        return Process()


def test_hybrid_cli_merges_deduplicates_and_keeps_secrets_private(tmp_path, monkeypatch, capsys, native):
    processes = FakeProcesses(monkeypatch)
    assert cli.main(["discover", "--aranum", "--domain", "lab.example", "--dc-ip", IP,
                     "--user", "reader", "--password", SECRET, "--hash", HASH,
                     "--nmap", str(tmp_path / "scan.xml"),
                     "--output", str(tmp_path), "--json", "--timeout", "7"]) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    section = report["aranum_enumeration"]
    assert section["label"] == "aranum enumeration" and section["status"] == "complete"
    assert report["discovery"][0]["reason"] == "native_viable"
    assert section["duplicates"] == 2  # one native relay + repeated aranum exposure
    assert {r["code"] for r in section["findings"]} == {
        "aranum_observation", "recursive_smb_listing", "http_source_product"}
    assert len(section["findings"]) == 3
    assert section["hosts"] == [{"host": IP, "source": "aranum"}]
    assert len(section["services"]) == 2
    assert [stage for stage, _ in processes.calls] == ["auto", "report", "iterative", "iterative_report"]
    assert all(t == 7 for t in processes.waits)
    for secret in (SECRET, HASH):
        assert secret not in captured.out + captured.err
    assert "auto-enum.sh" in processes.calls[0][1][1]
    assert "purplesploit/vendor/aranum/" in processes.calls[0][1][1]
    assert "--enum-output" in processes.calls[2][1]
    assert "-H" in processes.calls[0][1] and HASH in processes.calls[0][1]


def test_hybrid_is_deterministic_across_private_run_paths(tmp_path, monkeypatch, native):
    FakeProcesses(monkeypatch)
    config = cfg(tmp_path)
    first = ValidationOrchestrator(config).discover([IP])["aranum_enumeration"]
    second = ValidationOrchestrator(config).discover([IP])["aranum_enumeration"]
    assert first == second
    assert len(list((tmp_path / "enum").iterdir())) == 2


def test_plain_discovery_does_not_enumerate(tmp_path, monkeypatch, native):
    def forbidden(*args):
        pytest.fail("plain discover must keep native behavior")
    monkeypatch.setattr(CliAranumRunner, "findings_path", forbidden)
    assert "aranum_enumeration" not in ValidationOrchestrator(cfg(tmp_path, aranum=False)).discover([IP])


def test_flag_requires_inventory_before_any_work(monkeypatch, capsys):
    monkeypatch.setattr(cli, "build_config", lambda *args: pytest.fail("must reject before reading secrets"))
    with pytest.raises(SystemExit) as exc:
        cli.main(["discover", "--aranum", "--domain", "lab.example", "--dc-ip", IP])
    assert exc.value.code == 2
    assert "--aranum needs --nmap or --findings-json" in capsys.readouterr().err


@pytest.mark.parametrize("stage", ["auto", "report", "iterative", "iterative_report"])
@pytest.mark.parametrize("failure", ["exit", "timeout"])
def test_process_failures_are_coded_and_native_completes(tmp_path, monkeypatch, native, stage, failure):
    processes = FakeProcesses(monkeypatch, fail_stage=stage, failure=failure)
    orch = ValidationOrchestrator(cfg(tmp_path))
    report = orch.discover([IP])
    section = report["aranum_enumeration"]
    assert report["discovery"][0]["reason"] == "native_viable"
    assert section["status"] == "inconclusive" and section["reason"] == f"aranum_{stage}_{failure}"
    assert section["findings"] == section["hosts"] == section["services"] == []
    assert SECRET not in json.dumps(report) and HASH not in json.dumps(report)
    assert processes.calls[-1][0] == stage
    assert processes.killed == ([(12345, signal.SIGKILL)] if failure == "timeout" else [])


@pytest.mark.parametrize("stage", ["report", "iterative_report"])
@pytest.mark.parametrize("failure", ["missing", "empty", "malformed", "schema"])
def test_bad_findings_fail_closed(tmp_path, monkeypatch, native, stage, failure):
    FakeProcesses(monkeypatch, fail_stage=stage, failure=failure)
    orch = ValidationOrchestrator(cfg(tmp_path))
    report = orch.discover([IP])
    section = report["aranum_enumeration"]
    assert section["status"] == "inconclusive"
    assert section["reason"] == "aranum_findings_" + ("malformed" if failure == "schema" else failure)
    assert not section["findings"] and report["discovery"]
    assert orch.aranum.findings_path(orch.config) is None  # never a dangling path


@pytest.mark.parametrize("failure", ["exit", "timeout", "missing", "empty", "malformed"])
def test_legacy_runner_is_fail_closed_without_hybrid(tmp_path, monkeypatch, failure):
    FakeProcesses(monkeypatch, fail_stage="report", failure=failure)
    config = cfg(tmp_path, aranum=False)
    runner = CliAranumRunner()
    assert runner.findings_path(config) is None
    orch = ValidationOrchestrator(config, aranum=runner)
    report = orch.run()
    assert report["findings_total"] == 0
    assert report["aranum_enumeration"]["status"] == "inconclusive"


def test_prior_first_pass_is_reused_with_inventory(tmp_path, monkeypatch, native):
    prior = tmp_path / "prior" / "findings.json"
    write_json(prior, {"findings": RAW})
    write_json(prior.parent / "inventory.json", INVENTORY)
    processes = FakeProcesses(monkeypatch)
    report = ValidationOrchestrator(cfg(tmp_path, nmap_input=None, findings_json=prior)).discover([IP])
    assert report["aranum_enumeration"]["status"] == "complete"
    assert [s for s, _ in processes.calls] == ["iterative", "iterative_report"]


def test_prior_first_pass_without_inventory_is_inconclusive(tmp_path, monkeypatch, native):
    prior = tmp_path / "prior" / "findings.json"
    write_json(prior, {"findings": RAW})
    processes = FakeProcesses(monkeypatch)
    report = ValidationOrchestrator(cfg(tmp_path, nmap_input=None, findings_json=prior)).discover([IP])
    assert report["aranum_enumeration"]["reason"] == "aranum_inventory_missing"
    assert processes.calls == []


@pytest.mark.parametrize("doc", [[], {"findings": []}])
def test_valid_empty_findings_are_not_fabricated(tmp_path, monkeypatch, native, doc):
    FakeProcesses(monkeypatch, findings=doc)
    config = cfg(tmp_path, aranum=False)
    orch = ValidationOrchestrator(config)
    assert orch.enumerate() == []
    assert orch.aranum_section["status"] == "complete"


def test_injected_runner_exception_never_becomes_public(tmp_path, native):
    class BadRunner:
        def findings_path(self, config):
            raise RuntimeError(SECRET)
    report = ValidationOrchestrator(cfg(tmp_path), aranum=BadRunner()).discover([IP])
    assert report["aranum_enumeration"]["reason"] == "aranum_error"
    assert SECRET not in json.dumps(report)


def test_iterative_error_file_does_not_fabricate_listing(tmp_path):
    iterative, view = tmp_path / "iterative", tmp_path / "view"
    listing = iterative / "smb" / f"{IP}_Docs_recursive_ls.txt"
    listing.parent.mkdir(parents=True)
    listing.write_text("NT_STATUS_ACCESS_DENIED " + SECRET)
    assert aranum_enum.iterative_report_tree(iterative, view, INVENTORY) == []


def test_discover_help_teaches_hybrid_mode(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["discover", "--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    for fragment in ("IOC25", "--aranum", "auto-enum.sh", "iterative-enum.sh",
                     "--nmap or --findings-json", "never starts nmap", "inventory.json", "INCONCLUSIVE"):
        assert fragment in text


def test_human_output_has_aranum_section(tmp_path, monkeypatch, capsys, native):
    FakeProcesses(monkeypatch)
    assert cli.main(["discover", "--aranum", "--domain", "lab.example", "--dc-ip", IP,
                     "--nmap", "scan.xml", "--output", str(tmp_path), "--human"]) == 0
    assert "aranum enumeration: complete" in capsys.readouterr().out


def test_real_vendored_report_consumes_fixture_outputs(tmp_path, monkeypatch, native):
    """Only report.py runs for real, on local files; enum scripts remain fake."""
    runner = CliAranumRunner()
    invoke = runner._invoke

    def fixture_enum(argv, config, stage):
        if stage in {"report", "iterative_report"}:
            return invoke(argv, config, stage)
        out = Path(argv[argv.index("-o") + 1])
        write_json(out / "inventory.json", INVENTORY)
        if stage == "auto":
            text = out / "smb" / IP / "fixture.txt"
            text.parent.mkdir(parents=True)
            text.write_text("UNCONSTRAINED DELEGATION\n")
        else:
            text = out / "smb" / "nxc_shares_users.txt"
            text.parent.mkdir(parents=True)
            text.write_text(f"SMB {IP} 445 HOST UNAUTH Redis {SECRET}\n")
            (text.parent / f"{IP}_Docs_recursive_ls.txt").write_text(
                "  654 blocks of size 1024. 321 blocks available\n")

    monkeypatch.setattr(runner, "_invoke", fixture_enum)
    report = ValidationOrchestrator(cfg(tmp_path), aranum=runner).discover([IP])
    section = report["aranum_enumeration"]
    assert section["status"] == "complete", section
    assert {r["code"] for r in section["findings"]} >= {
        "UNCONSTRAINED-DELEG", "aranum_observation", "recursive_smb_listing"}
    assert SECRET not in json.dumps(report)


def test_merge_order_and_entity_deduplication(tmp_path, native):
    rows = [map_finding({"host": IP, "service": "ldap", "severity": severity,
                         "rule_id": "promoted-kerberoast-spn",
                         "line": f"Kerberoastable SPN account {account} : MSSQLSvc/db"})
            for account, severity in (("svc1", "low"), ("svc1", "high"), ("svc2", "medium"))]
    forward = aranum_enum.section(rows, INVENTORY, [native], cfg(tmp_path))
    reverse = aranum_enum.section(list(reversed(rows)), INVENTORY, [native], cfg(tmp_path))
    assert forward == reverse
    assert len(forward["findings"]) == 2 and forward["duplicates"] == 1


def test_nonviable_native_probe_does_not_suppress_observed_aranum_finding(tmp_path, native):
    native.viable = False
    section = aranum_enum.section([map_finding(RAW[0])], INVENTORY, [native], cfg(tmp_path))
    assert section["findings"][0]["code"] == "NTLM-RELAY"
    assert section["duplicates"] == 0


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_invalid_time_budget_never_launches_process(tmp_path, monkeypatch, timeout):
    processes = FakeProcesses(monkeypatch)
    runner = CliAranumRunner()
    assert runner.findings_path(cfg(tmp_path, tool_timeout_s=timeout)) is None
    assert runner.reason == "aranum_invalid_timeout" and not processes.calls


def test_missing_vendor_resource_fails_closed(tmp_path, monkeypatch, native):
    processes = FakeProcesses(monkeypatch)
    monkeypatch.setattr(orchestrator, "resource", lambda *args: tmp_path / "missing")
    report = ValidationOrchestrator(cfg(tmp_path)).discover([IP])
    assert report["aranum_enumeration"]["reason"] == "aranum_resource_unavailable"
    assert not processes.calls


@pytest.mark.parametrize("text,reason", [
    ("", "empty"), ("   ", "empty"), ("{", "malformed"), ("{}", "malformed"),
    ('{"findings": {}}', "malformed"), ('{"findings": [null]}', "malformed"),
    ('{"findings": [{"line": []}]}', "malformed"),
])
def test_supplied_bad_findings_are_validated_without_hybrid(tmp_path, text, reason):
    path = tmp_path / "findings.json"
    path.write_text(text)
    runner = CliAranumRunner()
    assert runner.findings_path(cfg(tmp_path, aranum=False, findings_json=path)) is None
    assert runner.reason == f"aranum_findings_{reason}"


def test_provider_controlled_fields_and_ipv6_zone_never_leak(tmp_path):
    rows = [map_finding({key: SECRET for key in (
        "host", "service", "severity", "rule_id", "category", "finding_id", "line", "evidence_path")})]
    section = aranum_enum.section(rows, {"hosts": [{"ip": "fe80::1%other-private-zone"}]}, [], cfg(tmp_path))
    text = json.dumps(section)
    assert SECRET not in text and "other-private-zone" not in text
    assert section["findings"][0]["code"] == "aranum_observation"


def test_failed_rerun_cannot_reuse_stale_findings(tmp_path, monkeypatch):
    processes = FakeProcesses(monkeypatch)
    runner, config = CliAranumRunner(), cfg(tmp_path)
    path = runner.findings_path(config)
    assert path.is_file()
    assert path.parent.stat().st_mode & 0o777 == 0o700
    processes.fail_stage, processes.failure = "auto", "exit"
    assert runner.findings_path(config) is None and path.is_file()
    assert runner.reason == "aranum_auto_exit"


def test_launch_exception_is_private_and_native_survives(tmp_path, monkeypatch, native):
    def fail(*args, **kwargs):
        raise OSError(SECRET)
    monkeypatch.setattr(orchestrator.subprocess, "Popen", fail)
    report = ValidationOrchestrator(cfg(tmp_path)).discover([IP])
    assert report["aranum_enumeration"]["reason"] == "aranum_error"
    assert report["discovery"] and SECRET not in json.dumps(report)


def test_iterative_artifact_budget_is_fail_closed(tmp_path, monkeypatch):
    listing = tmp_path / "iterative" / "smb" / f"{IP}_Docs_recursive_ls.txt"
    listing.parent.mkdir(parents=True)
    listing.write_text("654 blocks of size 1024. 321 blocks available\n")
    monkeypatch.setattr(aranum_enum, "MAX_ITERATIVE_BYTES", 1)
    with pytest.raises(aranum_enum.AranumFailure, match="^aranum_iterative_too_large$"):
        aranum_enum.iterative_report_tree(listing.parent.parent, tmp_path / "view", INVENTORY)


def test_supplied_partial_findings_are_inconclusive(tmp_path):
    path = tmp_path / "findings.json"
    write_json(path, {"partial": True, "findings": RAW})
    runner = CliAranumRunner()
    assert runner.findings_path(cfg(tmp_path, aranum=False, findings_json=path)) is None
    assert runner.reason == "aranum_findings_partial"


def test_public_ids_are_not_verifiers_for_provider_secrets(tmp_path):
    first = aranum_enum.section([map_finding({"host": SECRET, "line": SECRET})], {}, [], cfg(tmp_path))
    second = aranum_enum.section([map_finding({"host": HASH, "line": HASH})], {}, [], cfg(tmp_path))
    assert first == second  # fixed coded metadata and ordinal, independent of secret bytes
