"""Operator ADCS inventory: one read, bounded public facts, honest failures."""
from __future__ import annotations

import json

from purplesploit.validation import adcs_inventory, cli
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, ExecutorContext, RunResult,
)


FIND = """Certipy v5
Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
    [!] Vulnerabilities
      ESC7 : Current user has ManageCA
Certificate Templates
  0
    Template Name : AGENT
    Certificate Authorities : LAB-CA
      ESC3 : Certificate Request Agent EKU
  1
    Template Name : VICTIM-AUTH
    Certificate Authorities : LAB-CA
"""


def test_single_observed_esc1_binding_requires_unique_in_scope_issuer():
    report = {"status": "complete",
              "certificate_authorities": [{"name": "LAB-CA", "dns_name": "ca.lab.example"}],
              "certificate_templates": [{"name": "UserTemplate",
                                         "certificate_authorities": ["LAB-CA"],
                                         "esc": ["ESC1"]}]}
    resolve = lambda host: {"192.0.2.20"} if host == "ca.lab.example" else {host}
    expected = {"template": "UserTemplate", "ca": "LAB-CA",
                "ca_host": "ca.lab.example"}
    assert adcs_inventory.single_esc1_binding(report, ["192.0.2.20"],
                                              resolve=resolve) == expected
    assert adcs_inventory.single_esc1_binding(report, ["ca.lab.example"],
                                              resolve=resolve) == expected
    assert adcs_inventory.single_esc1_binding(report, ["192.0.2.21"],
                                              resolve=resolve) is None
    report["certificate_templates"].append({"name": "OtherTemplate",
                                            "certificate_authorities": ["LAB-CA"],
                                            "esc": ["ESC1"]})
    matches = adcs_inventory.esc1_candidates(report, ["192.0.2.20"],
                                             resolve=resolve)
    assert {item["params"]["template"] for item in matches} == {
        "UserTemplate", "OtherTemplate"}
    assert all(item["host"] == "192.0.2.20" for item in matches)
    assert adcs_inventory.single_esc1_binding(report, ["192.0.2.20"],
                                              resolve=resolve) is None


class Runner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, argv, *, timeout=None):
        self.calls.append((argv, timeout))
        return self.result


def context(tmp_path, result, *, authorized=True, password="test-only"):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password=password, output_dir=tmp_path)
    runner = Runner(result)
    return ExecutorContext(cfg, runner, AuthorizedLabProvider(authorized), tmp_path), runner


def test_parse_inventory_keeps_observed_ca_template_and_esc_fields():
    result = adcs_inventory.parse_certipy_inventory(FIND)
    assert result == {
        "complete": True,
        "certificate_authorities": [
            {"name": "LAB-CA", "dns_name": "ca.lab.example", "esc": ["ESC7"]}],
        "certificate_templates": [
            {"name": "AGENT", "certificate_authorities": ["LAB-CA"], "esc": ["ESC3"]},
            {"name": "VICTIM-AUTH", "certificate_authorities": ["LAB-CA"], "esc": []}],
    }
    assert not adcs_inventory.parse_certipy_inventory(
        FIND.replace("Certificate Templates\n", ""))["complete"]
    duplicate = FIND.replace("  1\n    Template Name : VICTIM-AUTH",
                             "  1\n    Template Name : AGENT")
    assert len(adcs_inventory.parse_certipy_inventory(duplicate)["certificate_templates"]) == 2
    malicious = FIND.replace("AGENT", "AGENT\x01injected")
    assert adcs_inventory.parse_certipy_inventory(malicious)["certificate_templates"][0]["name"] == "AGENTinjected"


def test_inventory_requires_successful_auth_read_and_never_emits_password(tmp_path):
    ctx, runner = context(tmp_path, RunResult(0, stdout=FIND))
    result = adcs_inventory.run_inventory(ctx, vulnerable_only=True)
    assert result["status"] == "complete"
    assert (result["ca_count"], result["template_count"],
            result["vulnerable_template_count"]) == (1, 2, 1)
    assert result["certificate_templates"][0]["esc"] == ["ESC3"]
    assert runner.calls[0][0][-1] == "-vulnerable"
    assert "test-only" not in json.dumps(result)
    assert "test-only" in runner.calls[0][0]
    failed, _ = context(tmp_path, RunResult(1, stdout=FIND, stderr="private error"))
    assert adcs_inventory.run_inventory(failed)["reason"] == "tool_failed"
    partial, _ = context(tmp_path, RunResult(0, stdout="Certificate Authorities\n"))
    assert adcs_inventory.run_inventory(partial)["reason"] == "incomplete_response"
    denied, denied_runner = context(tmp_path, RunResult(0, stdout=FIND), authorized=False)
    assert adcs_inventory.run_inventory(denied)["reason"] == "authorization_denied"
    assert denied_runner.calls == []
    no_credential, no_credential_runner = context(tmp_path, RunResult(0, stdout=FIND),
                                                  password=None)
    assert adcs_inventory.run_inventory(no_credential)["reason"] == "credential_required"
    assert no_credential_runner.calls == []


def test_inventory_accepts_explicit_selected_ticket(tmp_path):
    ctx, runner = context(tmp_path, RunResult(0, stdout=FIND), password=None)
    ctx.config.use_kerberos_cache = True
    ctx.config.kdc_host = "dc.lab.example"
    result = adcs_inventory.run_inventory(ctx)
    assert result["status"] == "complete"
    assert runner.calls[0][0][-2:] == ["-k", "-no-pass"]


def test_operator_cli_saves_same_json_and_keeps_stdout_parseable(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "SubprocessRunner",
                        lambda default_timeout: Runner(RunResult(0, stdout=FIND)))
    status = cli.main([
        "adcs-inventory", "--domain", "lab.example", "--dc-ip", "dc.lab.example",
        "--user", "lowpriv", "--password", "test-only",
        "--output", str(tmp_path), "--vulnerable"])
    report = json.loads(capsys.readouterr().out)
    assert status == 0 and report["status"] == "complete"
    assert json.loads((tmp_path / "adcs-inventory.json").read_text()) == report
    assert (tmp_path / "adcs-inventory.json").stat().st_mode & 0o777 == 0o600


def test_inventory_help_exposes_only_needed_operator_flags():
    parser = cli.build_parser()
    command = next(action for action in parser._subparsers._group_actions).choices["adcs-inventory"]
    options = set(command._option_string_actions)
    assert {"--domain", "--dc-ip", "--user", "--password", "--hash", "--as-cred",
            "--output", "--vulnerable"} <= options
    assert "--allow-destructive" not in options
    assert "--nmap" not in options
