"""Verbose privesc findings share one public schema across every surface."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

from purplesploit.services.broker import PublicJobResult
from purplesploit.services.privesc_presentation import (
    present_coded_finding,
    present_registry_result,
)
from purplesploit.services.registry_api import RegistrySurface


REQUIRED = {
    "check_title", "category", "technique", "verification",
    "observed_evidence", "severity", "confidence", "remediation", "references",
}


def _envelope(capability_id, reference, **result):
    return {
        "capability_id": capability_id,
        "surface_kind": "aranum",
        "status": "complete",
        "job_id": "fixture-job",
        "result": {"findings_ref": str(reference), **result},
    }


def test_single_host_vectors_become_verbose_secret_safe_findings(tmp_path):
    secret = "DO-NOT-PUBLISH-RAW-EVIDENCE"
    reference = tmp_path / "findings.json"
    reference.write_text(json.dumps({
        "schema": "aranum.privesc.v1",
        "capability_id": "aranum/privesc-enum",
        "target_host": "192.0.2.44",
        "vectors": [{
            "vector_id": "abc123def456", "script": "sudo-enum.sh",
            "section": "gtfobins-matches-in-allowed-commands", "severity": "critical",
            "raw_output": secret,
        }, {
            "vector_id": "badbadbadbad", "script": secret,
            "section": secret, "severity": secret,
        }],
    }))

    presented = present_registry_result(
        _envelope("aranum/privesc-enum", reference)
    )
    finding = presented["result"]["findings"][0]

    assert presented["result"]["findings_schema"] == "purplesploit.privesc.findings.v1"
    assert presented["result"]["findings_count"] == 1
    assert REQUIRED <= set(finding)
    assert finding["check_title"].startswith("Sudo policy and GTFOBins exposure")
    assert finding["category"] == "local_privilege_escalation"
    assert finding["technique"] == "Sudo and Sudo Caching"
    assert finding["verification"]["command"] == "bash ./sudo-enum.sh"
    assert finding["verification"]["procedure"]
    assert finding["observed_evidence"]["affected_hosts"] == ["192.0.2.44"]
    assert finding["observed_evidence"]["source_script"] == "sudo-enum.sh"
    assert finding["severity"] == "critical"
    assert finding["confidence"] == "observed"
    assert finding["remediation"] and finding["references"]
    assert secret not in json.dumps(presented)


def test_single_host_duplicate_markers_collapse_into_one_actionable_finding(tmp_path):
    reference = tmp_path / "findings.json"
    reference.write_text(json.dumps({
        "capability_id": "aranum/privesc-enum",
        "target_host": "192.0.2.44",
        "vectors": [
            {"vector_id": f"{index:012x}", "script": "Get-ServiceMisconfig.ps1",
             "section": "modifiable-service-registry-keys", "severity": "info"}
            for index in range(20)
        ],
    }))

    presented = present_registry_result(_envelope("aranum/privesc-enum", reference))
    finding, = presented["result"]["findings"]
    assert finding["observed_evidence"]["occurrences"] == 20
    assert finding["observed_evidence"]["affected_hosts"] == ["192.0.2.44"]


def test_fleet_classes_preserve_full_host_evidence_and_windows_procedure(tmp_path):
    reference = tmp_path / "fleet-findings.json"
    reference.write_text(json.dumps({
        "schema": "aranum.fleet-privesc.v1",
        "capability_id": "aranum/fleet-privesc",
        "classes": [{
            "class_id": "111111111111", "os": "windows",
            "script": "Get-ServiceMisconfig.ps1",
            "section": "modifiable-service-binaries", "severity": "warn",
            "affected_hosts": ["host-a", "host-b"], "occurrences": 3,
        }],
    }))

    presented = present_registry_result(
        _envelope("aranum/fleet-privesc", reference)
    )
    finding = presented["result"]["findings"][0]

    assert REQUIRED <= set(finding)
    assert finding["id"] == "111111111111"
    assert finding["technique"] == "Service Permission Weakness"
    assert finding["verification"]["command"].endswith(
        r"-File .\Get-ServiceMisconfig.ps1"
    )
    assert finding["observed_evidence"]["affected_hosts"] == ["host-a", "host-b"]
    assert finding["observed_evidence"]["occurrences"] == 3


def test_non_privesc_results_are_unchanged_and_input_is_never_mutated():
    original = {
        "capability_id": "module/recon/nmap#fast-scan",
        "result": {"value": [1, 2]},
    }
    presented = present_registry_result(original)
    presented["result"]["value"].append(3)

    assert original == {
        "capability_id": "module/recon/nmap#fast-scan",
        "result": {"value": [1, 2]},
    }


def test_coded_observation_uses_the_same_verbose_guidance():
    finding = present_coded_finding({
        "script": "Get-TokenPrivileges.ps1", "section": "impersonation",
        "severity": "warn", "os": "windows",
    }, "win-host", "aranum/fleet-privesc")

    assert finding["verification"]["command"].endswith(
        r"-File .\Get-TokenPrivileges.ps1"
    )
    assert "token privileges" in finding["verification"]["procedure"].lower()
    assert finding["observed_evidence"]["affected_hosts"] == ["win-host"]
    assert finding["remediation"] and finding["references"]


def test_web_surface_returns_the_same_canonical_presentation(tmp_path):
    reference = tmp_path / "findings.json"
    reference.write_text(json.dumps({
        "capability_id": "aranum/fleet-privesc",
        "classes": [{
            "class_id": "222222222222", "os": "linux", "script": "cron-enum.sh",
            "section": "writable-scripts-referenced-by-cron", "severity": "warn",
            "affected_hosts": ["web-host"], "occurrences": 2,
        }],
    }))
    public = PublicJobResult(
        "aranum/fleet-privesc", "aranum", "complete", "web-job",
        {"findings_ref": str(reference)},
    )
    surface = object.__new__(RegistrySurface)
    surface.broker = MagicMock()
    surface.broker.registry = {"aranum/fleet-privesc": object()}
    surface.broker.run.return_value = public
    surface._invocation = MagicMock(return_value=(
        "aranum/fleet-privesc", SimpleNamespace(), None, None,
    ))
    surface.describe = MagicMock(return_value={
        "execution_mode": "sync", "metadata": {},
    })
    surface._consume_private_result = MagicMock()
    surface._remember_result = MagicMock()

    rendered = surface.run({"id": "aranum/fleet-privesc"})

    assert rendered == present_registry_result(public.to_dict())
    assert rendered["result"]["findings"][0]["verification"]["command"] == \
        "bash ./cron-enum.sh"
    surface._remember_result.assert_called_once_with(
        "aranum/fleet-privesc", rendered,
    )
