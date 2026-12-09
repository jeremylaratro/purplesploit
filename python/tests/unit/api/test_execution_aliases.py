"""Compatibility execution endpoints are aliases of the shared broker surface."""
from __future__ import annotations

import json
import subprocess

from fastapi.testclient import TestClient
import pytest

from purplesploit.services.server import build_application


@pytest.fixture
def client(tmp_path):
    app = build_application(data_dir=tmp_path, insecure=True)
    with TestClient(app) as test_client:
        yield test_client


@pytest.mark.parametrize("path", [
    "/api/v1/executions",
    "/api/c2/module/execute",
])
def test_compat_execution_delegates_to_registry_and_denies_without_confirmation(
        client, monkeypatch, path):
    surface = client.app.state.registry_surface
    original = surface.run
    calls = []

    def delegated(invocation):
        calls.append(invocation)
        return original(invocation)

    monkeypatch.setattr(surface, "run", delegated)
    monkeypatch.setattr(
        subprocess, "run",
        lambda *args, **kwargs: pytest.fail("unconfirmed capability executed"),
    )
    response = client.post(path, json={
        "module_path": "network/nxc_rdp",
        "operation_name": "Test Authentication",
        "options": {"rhost": "192.0.2.17"},
    })

    assert response.status_code == 200
    assert len(calls) == 1
    assert calls[0] == {
        "id": "module/network/nxc_rdp#test-auth",
        "inputs": {"RHOST": "192.0.2.17"},
        "confirm_destructive": False,
        "background": False,
    }
    body = response.json()
    public = body["result"] if path.startswith("/api/c2/") else body
    assert public["status"] == "incomplete"
    assert public["result"]["reason"] == "destructive_unconfirmed"
    assert body["success"] is False


@pytest.mark.parametrize("path", [
    "/api/v1/executions",
    "/api/c2/module/execute",
])
def test_explicit_confirmation_executes_once_and_returns_only_public_result(
        client, monkeypatch, path):
    calls = []
    secret_output = "fixture-secret-that-must-stay-private"

    def external(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, secret_output, "")

    monkeypatch.setattr(subprocess, "run", external)
    response = client.post(path, json={
        "module_path": "network/nxc_rdp",
        "operation_name": "test-auth",
        "options": {"RHOST": "192.0.2.18"},
        "confirm_destructive": True,
    })

    assert response.status_code == 200
    assert len(calls) == 1
    body = response.json()
    public = body["result"] if path.startswith("/api/c2/") else body
    assert public["capability_id"] == "module/network/nxc_rdp#test-auth"
    assert public["status"] == "success"
    assert body["success"] is True
    assert secret_output not in json.dumps(body)


def test_execution_alias_rejects_unrepresentable_multi_target_request(client):
    response = client.post("/api/v1/executions", json={
        "module_path": "network/nxc_rdp",
        "targets": ["192.0.2.20", "192.0.2.21"],
        "confirm_destructive": True,
    })
    assert response.status_code == 422
    assert response.json()["detail"] == "multiple_targets_not_supported"
