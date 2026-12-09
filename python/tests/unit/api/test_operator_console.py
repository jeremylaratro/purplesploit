"""Regression contracts for the unified operator console and its versioned API."""
from __future__ import annotations

import json

from fastapi.testclient import TestClient
import pytest

from purplesploit.services.server import build_application


@pytest.fixture
def console(tmp_path):
    with TestClient(build_application(data_dir=tmp_path, insecure=True)) as client:
        yield client


def test_console_shell_and_manifest_cover_every_operator_workspace(console):
    shell = console.get("/")
    assert shell.status_code == 200
    assert "/static/js/console.js" in shell.text
    assert "/static/css/console.css" in shell.text
    assert "/static/js/app.js" not in shell.text

    expected = {
        "overview", "inventory", "capabilities", "validation", "assessments",
        "workflows", "findings", "jobs", "reports", "extensions", "terminal",
    }
    for workspace in expected:
        assert f'data-view="{workspace}"' in shell.text

    manifest = console.get("/api/v1/console")
    assert manifest.status_code == 200
    assert manifest.json()["legacy_aliases"]["status"] == "deprecated"
    assert console.get("/api/v1/overview").json()["status"] == "operational"
    assert console.app.state.operator_runtime.registry_surface is console.app.state.registry_surface

    script = console.get("/static/js/console.js").text
    assert 'api.post("/api/v1/registry/prepare", prepareBody)' in script
    assert 'api.get("/api/v1/registry/context")' in script
    assert 'api.get("/api/v1/registry/capabilities")' in script
    assert 'item.id.startsWith("validation/")' in script
    assert 'target_param: "capability form"' in script
    assert 'api.put("/api/v1/registry/workspace"' in script
    assert "item.capability_id || item.technique || item.id" in script
    assert "...(registryJobs.jobs || [])" in script
    assert "window.scrollTo({ top: 0" in script
    assert 'history.scrollRestoration = "manual"' in script
    assert '.focus({ preventScroll: true })' in script
    assert 'badge("posture unknown", "warning")' in script
    assert "data-registry-decision" in script
    assert "data-registry-cancel" in script
    assert "showing first" in script
    assert 'const AUTH_CREDENTIAL_TYPES = ["password", "nthash", "aeskey", "ccache"]' in script
    assert "item.credential_types || AUTH_CREDENTIAL_TYPES" in script
    assert "function renderCapabilityResult(value)" in script
    assert "Exact verification command" in script
    assert "Observed evidence" in script
    assert "finding.remediation" in script
    assert 'innerHTML = renderCapabilityResult(result)' in script
    assert 'renderCapabilityResult(item.result)' in script
    assert 'item.metadata?.presentation' in script
    assert "Technique and verification procedure" in script
    assert 'button.disabled = true' in script
    assert 'Generating ${escapeHtml(report.dataset.format.toUpperCase())}' in script


def test_versioned_target_crud_and_legacy_alias_share_one_backend(console):
    created = console.post("/api/v1/targets", json={
        "type": "network", "identifier": "192.0.2.10", "name": "fixture",
        "description": "browser regression fixture",
    })
    assert created.status_code == 201
    assert console.get("/api/targets").json()[0]["ip"] == "192.0.2.10"

    updated = console.put("/api/v1/targets/192.0.2.10", json={
        "type": "network", "identifier": "192.0.2.11", "name": "renamed",
        "metadata": {"owner": "tests"},
    })
    assert updated.status_code == 200
    assert updated.json()["identifier"] == "192.0.2.11"
    assert updated.json()["metadata"] == {"owner": "tests"}

    assert console.delete("/api/v1/targets/renamed").status_code == 200
    assert console.get("/api/v1/targets").json() == []


def test_versioned_credential_crud_never_returns_secret_material(console):
    created = console.post("/api/v1/credentials", json={
        "name": "fixture", "username": "operator", "domain": "LAB",
        "password": "not-a-real-secret",
    })
    assert created.status_code == 201
    public = created.json()
    assert public["has_password"] is True
    assert "password" not in public and "hash" not in public

    duplicate = console.post("/api/v1/credentials", json={
        "name": "fixture", "username": "operator", "domain": "LAB",
    })
    assert duplicate.status_code == 409

    ref = public["account_ref"]
    updated = console.put(f"/api/v1/credentials/{ref}", json={"name": "renamed"})
    assert updated.status_code == 200
    assert updated.json()["name"] == "renamed"
    assert updated.json()["has_password"] is True
    assert "not-a-real-secret" not in console.get("/api/v1/credentials").text
    assert console.get("/api/credentials").json()[0]["name"] == "renamed"
    compatibility = console.post("/api/v1/validation/creds/list", json={})
    assert compatibility.status_code == 200
    assert compatibility.json()["credentials"][0]["principal"] == "operator"
    assert "not-a-real-secret" not in compatibility.text

    assert console.delete(f"/api/v1/credentials/{ref}").status_code == 200
    assert console.get("/api/v1/credentials").json() == []


def test_host_scoped_username_password_round_trips_into_registry(console):
    assert console.post("/api/v1/targets", json={
        "type": "network", "identifier": "192.0.2.44", "name": "member01",
    }).status_code == 201
    credential = console.post("/api/v1/credentials", json={
        "name": "local-member-admin", "username": "local-admin", "password": "pw",
        "scope": "local", "local_host": "192.0.2.44",
    })
    assert credential.status_code == 201

    prepared = console.post("/api/v1/registry/prepare", json={
        "id": "aranum/privesc-enum", "target": "member01",
        "credential": credential.json()["account_ref"],
    })

    assert prepared.status_code == 200
    params = {item["name"]: item for item in prepared.json()["params"]}
    assert params["target_host"]["default"] == "192.0.2.44"
    assert params["username"]["default"] == "local-admin"
    assert params["password"]["resolved"] is True
    assert "pw" not in prepared.text


def test_validation_compatibility_credential_add_feeds_canonical_inventory(console):
    added = console.post("/api/v1/validation/creds/add", json={
        "user": "compat-user", "domain": "lab.test", "type": "password",
        "secret": "compatibility-only-secret", "dc_ip": "192.0.2.10",
    })
    assert added.status_code == 201
    inventory = console.get("/api/v1/credentials")
    assert inventory.status_code == 200
    assert inventory.json()[0]["username"] == "compat-user"
    assert inventory.json()[0]["secret_types"] == ["password"]
    assert "compatibility-only-secret" not in inventory.text


def test_console_command_history_and_session_cleanup(console):
    result = console.post("/api/v1/console/command", json={
        "command": "info", "session_id": "browser-regression",
    })
    assert result.status_code == 200
    assert "Framework Information" in result.json()["output"]

    sessions = console.get("/api/v1/console/sessions").json()["sessions"]
    assert any(item["id"] == "browser-regression" for item in sessions)
    assert console.delete("/api/v1/console/sessions/browser-regression").status_code == 200


def test_nmap_import_rejects_non_xml_and_openapi_exposes_canonical_routes(console):
    invalid = console.post(
        "/api/v1/imports/nmap",
        files={"file": ("scan.txt", b"not xml", "text/plain")},
    )
    assert invalid.status_code == 422

    paths = console.get("/openapi.json").json()["paths"]
    for path in (
        "/api/v1/console", "/api/v1/overview", "/api/v1/targets",
        "/api/v1/credentials", "/api/v1/services", "/api/v1/exploits",
        "/api/v1/imports/nmap", "/api/v1/console/command",
    ):
        assert path in paths


def test_registry_context_and_draft_survive_application_restart(tmp_path):
    data_dir = tmp_path / "shared-data"
    with TestClient(build_application(data_dir=data_dir, insecure=True)) as client:
        target = client.post("/api/v1/targets", json={
            "type": "network", "identifier": "192.0.2.10", "name": "dc01",
            "role": "domain_controller", "domain": "lab.test", "dc_ip": "192.0.2.10",
        })
        assert target.status_code == 201
        credential = client.post("/api/v1/credentials", json={
            "name": "operator", "username": "alice", "domain": "lab.test",
            "dcip": "192.0.2.10", "password": "restart-only-secret", "scope": "domain",
        }).json()
        context = {"target": "dc01", "credential": credential["account_ref"]}
        assert client.put("/api/v1/registry/context", json=context).json() == context
        draft = {
            "target": "dc01", "credential": credential["account_ref"],
            "config": {}, "inputs": {}, "background": False,
        }
        saved = client.put("/api/v1/registry/workspace", json={
            "id": "validation/LAPS", "draft": draft,
        })
        assert saved.status_code == 200

    with TestClient(build_application(data_dir=data_dir, insecure=True)) as client:
        assert client.get("/api/v1/registry/context").json() == context
        restored = client.get("/api/v1/registry/workspace").json()
        assert restored["selected"] == "validation/LAPS"
        assert restored["draft"] == draft
        assert "restart-only-secret" not in json.dumps(restored)
