"""Canonical sinks for registry-owned local audit/privesc results."""
from __future__ import annotations

import json
from unittest.mock import patch

from fastapi.testclient import TestClient

from purplesploit.registry.fleet import parse_host_scope
from purplesploit.registry.spec import (
    CapabilityProvider,
    CapabilitySpec,
    PreparedCapability,
    make_job_result,
)
from purplesploit.services.server import build_application


SECRET = "audit-private-password-sentinel"


class _CodedFleetAudit(CapabilityProvider):
    id = "test/coded-fleet-audit"

    def __init__(self):
        self.target = None

    def describe(self):
        return CapabilitySpec(
            self.id, "Coded fleet audit", "local_privesc", "aranum", "sync",
            metadata={"read_only": True},
        )

    def prepare(self, runtime, target_or_finding=None, credential_ref=None):
        self.target = target_or_finding

        def execute(_values):
            document = {
                "schema": "aranum.fleet-privesc.v1",
                "capability_id": self.id,
                "status": "complete",
                "classes": [
                    {
                        "class_id": "111111111111", "os": "linux", "transport": "ssh",
                        "script": "sudo-enum.sh", "section": "flags",
                        "severity": "critical", "exploitability": "direct",
                        "affected_host_count": 1, "occurrences": 1, "score": 3010001,
                        "affected_hosts": ["10.20.0.11"],
                    },
                    {
                        "class_id": "222222222222", "os": "windows", "transport": "winrm",
                        "script": "Get-ServiceMisconfig.ps1",
                        "section": "service-dacl-sc-exe-sdshow-non-builtin",
                        "severity": "warn", "exploitability": "direct",
                        "affected_host_count": 1, "occurrences": 1, "score": 2010001,
                        "affected_hosts": ["10.20.0.12"],
                    },
                    {
                        "class_id": "333333333333", "os": "windows",
                        "transport": "smbexec", "script": "Get-TokenPrivileges.ps1",
                        "section": "preamble", "severity": "info",
                        "exploitability": "chain", "affected_host_count": 1,
                        "occurrences": 1, "score": 1020001,
                        "affected_hosts": ["10.20.0.13"],
                    },
                ],
                "inconclusive_hosts": [
                    {"host": "10.20.0.14", "error_code": "transport_unreachable"},
                ],
            }
            return make_job_result(
                self.id, "aranum", "complete",
                public={
                    "capability_id": self.id, "status": "complete",
                    "hosts_audited": 3, "hosts_affected": 3,
                },
                private={"findings_doc": document, "raw_records": {"secret": SECRET}},
            )

        return PreparedCapability(self.describe(), [], execute)


def test_coded_fleet_audit_reaches_history_assessment_findings_graph_and_exports(tmp_path):
    app = build_application(data_dir=tmp_path, insecure=True)
    provider = _CodedFleetAudit()
    app.state.registry.register(provider)

    with TestClient(app) as client:
        engagement = client.post(
            "/api/v1/assessments", json={"name": "Fleet audit"},
        ).json()
        repository = app.state.registry_surface.services.assessments.repository
        with patch.object(repository, "update", wraps=repository.update) as updates:
            response = client.post("/api/v1/registry/run", json={
                "id": provider.id,
                "target": {"hosts": ["10.20.0.11", "10.20.0.12", "10.20.0.13"]},
                "credential": {
                    "username": "audit-user", "password": SECRET,
                    "domain": "lab.test", "auth_scope": "domain",
                },
                "engagement_id": engagement["id"],
            })
        # One write records the execution and one atomically links every finding.
        assert updates.call_count == 2
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "complete"

        history = client.get(
            "/api/v1/executions", params={"engagement_id": engagement["id"]},
        ).json()
        assert len(history) == 1
        execution = history[0]
        finding_observations = [
            item for item in execution["observations"] if item["kind"] == "finding"
        ]
        assert {item["target"] for item in finding_observations} == {
            "10.20.0.11", "10.20.0.12", "10.20.0.13",
        }
        assert {item["attributes"]["transport"] for item in finding_observations} == {
            "ssh", "winrm", "smbexec",
        }
        for item in finding_observations:
            attributes = item["attributes"]
            assert attributes["technique"] == attributes["command"]
            assert attributes["check"] == attributes["procedure"]
            assert attributes["evidence_type"] == "coded-audit-signal"
            assert set(item["authorized_targets"]) == {
                "10.20.0.11", "10.20.0.12", "10.20.0.13", "lab.test",
            }
            assert item["auth_context"]["account_ref"]
            assert "password" not in item["auth_context"]

        detail = client.get(f"/api/v1/executions/{execution['request_id']}").json()
        assert detail == execution
        exported = client.get(
            f"/api/v1/assessments/{engagement['id']}/export",
        ).json()
        assert exported["executions"][0]["request_id"] == execution["request_id"]
        assert len(exported["findings"]) == 3

        findings = client.get("/api/v1/findings").json()
        assert len(findings) == 3
        assert {item["metadata"]["transport"] for item in findings} == {
            "ssh", "winrm", "smbexec",
        }
        assert all(item["evidence"][0]["metadata"]["procedure"] for item in findings)
        assert all(item["metadata"]["presentation"]["verification"]["command"]
                   for item in findings)
        assert all(item["metadata"]["presentation"]["verification"]["procedure"]
                   for item in findings)
        assert all(item["remediation"] and item["references"] for item in findings)
        graph = client.get("/api/v1/graph").json()
        graph_blob = json.dumps(graph)
        assert all(host in graph_blob for host in ("10.20.0.11", "10.20.0.12", "10.20.0.13"))
        reports = client.get("/api/v1/reports").json()
        assert reports["executions"][0]["request_id"] == execution["request_id"]

        persisted_blob = json.dumps({
            "history": history, "detail": detail, "export": exported,
            "findings": findings, "graph": graph, "reports": reports,
        })
        assert SECRET not in persisted_blob
        assert app.state.broker.tracked_ids() == []

    with TestClient(build_application(data_dir=tmp_path, insecure=True)) as restarted:
        graph_after_restart = restarted.get("/api/v1/graph").json()
        assert graph_after_restart["statistics"] == graph["statistics"]
        assert all(host in json.dumps(graph_after_restart) for host in (
            "10.20.0.11", "10.20.0.12", "10.20.0.13",
        ))


def test_managed_target_inventory_expands_for_fleet_and_policy_context(tmp_path):
    app = build_application(data_dir=tmp_path, insecure=True)
    framework = app.state.registry_surface.framework
    framework.database.add_target("network", "10.30.0.11", "linux-audit")
    framework.database.add_target("network", "10.30.0.12", "windows-audit")
    framework.database.add_target("web", "https://example.test", "web-only")

    resolved = app.state.registry_surface.runtime_factory.resolve_target(
        "aranum/fleet-privesc", "@inventory",
    )
    assert resolved == {
        "hosts": ["10.30.0.11", "10.30.0.12"],
        "source": "managed-target-inventory",
    }
    assert parse_host_scope(resolved) == ["10.30.0.11", "10.30.0.12"]
    assert app.state.broker._context_targets(resolved) == ["10.30.0.11", "10.30.0.12"]
