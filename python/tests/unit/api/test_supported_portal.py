"""Live contracts for the portal served by the supported three-entry build."""
from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

from purplesploit import __version__
from purplesploit.services.server import build_application


@pytest.fixture
def portal(tmp_path):
    with TestClient(build_application(data_dir=tmp_path, insecure=True)) as client:
        yield client


def test_dashboard_dependencies_share_the_supported_backend(portal):
    dashboard = portal.get("/")
    assert dashboard.status_code == 200
    assert dashboard.headers["cache-control"] == "no-store"
    assert portal.get("/static/js/app.js").headers["cache-control"] == "no-store"
    assert portal.get("/api/docs").status_code == 200
    banner = portal.get("/api/banner")
    assert banner.status_code == 200
    assert banner.json()["version"] == __version__

    for path in ("/api/targets", "/api/credentials", "/api/services", "/api/exploits"):
        response = portal.get(path)
        assert response.status_code == 200, path
        assert response.json() == [], path

    modules = portal.get("/api/c2/modules")
    assert modules.status_code == 200
    assert isinstance(modules.json(), list) and len(modules.json()) > 20


def test_dashboard_target_and_credential_lifecycle(portal):
    target = portal.post("/api/targets", json={"name": "loopback", "ip": "127.0.0.1"})
    assert target.status_code == 201
    assert target.json()["name"] == "loopback"
    assert portal.get("/api/services/127.0.0.1").json() == []
    analysis = portal.get("/api/analysis/127.0.0.1")
    assert analysis.status_code == 200
    assert analysis.json()["target"]["name"] == "loopback"

    credential = portal.post("/api/credentials", json={
        "name": "operator", "username": "operator", "password": "test-only-secret",
    })
    assert credential.status_code == 201
    public = credential.json()
    assert public["has_password"] is True
    assert "password" not in public and "hash" not in public

    stats = portal.get("/api/stats/overview").json()
    assert stats["total_targets"] == 1 and stats["total_credentials"] == 1
    assert portal.delete(f"/api/credentials/{public['account_ref']}").status_code == 200
    assert portal.delete("/api/targets/loopback").status_code == 200


def test_c2_rest_and_websocket_commands(portal):
    response = portal.post("/api/c2/command", json={"command": "help", "session_id": "test"})
    assert response.status_code == 200
    assert response.json()["success"] is True
    assert "Available Commands" in response.json()["output"]

    with portal.websocket_connect("/ws/c2/socket-test") as websocket:
        assert websocket.receive_json()["type"] == "connected"
        websocket.send_json({"command": "info"})
        result = websocket.receive_json()
        assert result["type"] == "output"
        assert f"Version:     {__version__}" in result["output"]


def test_static_shell_has_current_version_and_valid_docs_link(portal):
    for path in ("/", "/static/targets.html", "/static/target.html",
                 "/static/exploits.html", "/static/c2.html"):
        text = portal.get(path).text
        assert "v7.0.0" not in text, path
        assert "/api/docs" in text, path
