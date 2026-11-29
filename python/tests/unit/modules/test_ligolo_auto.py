"""Ligolo setup selects one foothold tunnel and confirms each dispersed agent."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from purplesploit.modules.deploy import ligolo_auto


class _API:
    def __init__(self):
        self.connected = {}
        self.calls = []

    def agents(self):
        return dict(self.connected)

    def ensure_interface_routes(self, interface, routes):
        self.calls.append(("routes", interface, list(routes)))

    def start_tunnel(self, agent_id, interface):
        self.calls.append(("tunnel", agent_id, interface))
        self.connected[agent_id]["Running"] = True

    def routes_active(self, interface, routes):
        return True


def _framework(targets):
    return SimpleNamespace(session=SimpleNamespace(
        targets=SimpleNamespace(list=lambda: targets),
        credentials=SimpleNamespace(get_current=lambda: {
            "username": "operator", "password": "private", "domain": "example.test"})))


def test_bring_up_starts_foothold_then_disperses_confirmed_hosts(monkeypatch, tmp_path):
    agent = tmp_path / "agent.exe"
    agent.write_bytes(b"binary")
    api = _API()
    deployments = []

    def deploy(framework, host, binary, connect, *, target_os, ssh_key):
        deployments.append((host, binary, target_os, connect))
        api.connected[str(len(deployments))] = {"Running": False}
        return {"success": True}

    monkeypatch.setattr(ligolo_auto, "_deploy", deploy)
    report = ligolo_auto.bring_up(
        _framework([{"ip": "10.0.0.2"}, {"ip": "10.0.0.3"},
                    {"ip": "10.0.0.3"}]),
        api=api, foothold="10.0.0.2", agent=str(agent),
        connect="10.0.0.1:11601", routes=["10.10.0.0/24"])

    assert report["success"] and report["tunnel_agent_id"] == "1"
    assert report["dispersed"] == ["10.0.0.3"] and report["failed"] == []
    assert [d[0] for d in deployments] == ["10.0.0.2", "10.0.0.3"]
    assert api.calls == [("routes", "ligolo", ["10.10.0.0/24"]),
                         ("tunnel", "1", "ligolo")]


def test_disperse_reports_unconfirmed_agent(monkeypatch, tmp_path):
    agent = tmp_path / "agent.exe"
    agent.write_bytes(b"binary")
    api = _API()
    deployments = []

    def deploy(framework, host, binary, connect, *, target_os, ssh_key):
        deployments.append(host)
        if host == "10.0.0.2":
            api.connected["1"] = {"Running": False}
        return {"success": True}

    def wait(api, previous, *, timeout=25):
        new = set(api.agents()) - previous
        if not new:
            raise ligolo_auto.LigoloAutoError("agent_not_connected")
        return sorted(new)[0]

    monkeypatch.setattr(ligolo_auto, "_deploy", deploy)
    monkeypatch.setattr(ligolo_auto, "_wait_new_agent", wait)
    report = ligolo_auto.bring_up(
        _framework([{"ip": "10.0.0.3"}]), api=api,
        foothold="10.0.0.2", agent=str(agent),
        connect="10.0.0.1:11601", routes=["10.10.0.0/24"])
    assert report["dispersed"] == [] and report["failed"] == ["10.0.0.3"]


@pytest.mark.parametrize("routes", [[], ["not-a-route"], ["10.0.0.1/24"]])
def test_setup_rejects_missing_or_ambiguous_routes_before_deploy(tmp_path, routes):
    agent = tmp_path / "agent.exe"
    agent.write_bytes(b"binary")
    with pytest.raises(ligolo_auto.LigoloAutoError):
        ligolo_auto.bring_up(_framework([]), api=_API(), foothold="10.0.0.2",
                             agent=str(agent), connect="10.0.0.1:11601",
                             routes=routes)


def test_interface_accepts_ligolo_null_routes_on_creation():
    api = ligolo_auto.LigoloAPI(18080, "private")
    calls = []

    def request(method, path, body=None):
        calls.append((method, path, body))
        if method == "GET":
            return {} if len(calls) == 1 else {"ligolo0": {"Active": True, "Routes": None}}
        return {"message": "ok"}

    api.request = request
    api.ensure_interface_routes("ligolo0", ["198.51.100.0/24"])
    assert ("POST", "/api/v1/routes", {"Interface": "ligolo0",
                                       "Route": ["198.51.100.0/24"]}) in calls


def test_tui_auto_uses_selected_foothold_and_session_context(monkeypatch, tmp_path):
    agent = tmp_path / "agent.exe"
    agent.write_bytes(b"binary")
    framework = _framework([{"ip": "10.0.0.2"}])
    framework.session.targets.get_current = lambda: {"ip": "10.0.0.2"}
    display = SimpleNamespace(print_success=lambda message: None,
                              print_warning=lambda message: None,
                              print_info=lambda message: None,
                              print_error=lambda message: pytest.fail(message))
    seen = {}
    monkeypatch.setattr(ligolo_auto, "start_proxy", lambda **kw: _API())

    def bring(framework, **kw):
        seen.update(kw)
        return {"success": True, "interface": "ligolo", "dispersed": [], "failed": []}

    monkeypatch.setattr(ligolo_auto, "bring_up", bring)
    ligolo_auto.command(framework, display, [
        "--agent", str(agent), "--connect", "10.0.0.1:11601",
        "--route", "10.10.0.0/24"])
    assert seen["foothold"] == "10.0.0.2"
    assert seen["routes"] == ["10.10.0.0/24"]
    assert seen["disperse"] is True


def test_setup_does_not_report_success_for_pending_routes():
    class _Pending(_API):
        def routes_active(self, interface, routes):
            return False

    with pytest.raises(ligolo_auto.LigoloAutoError, match="routes_not_active"):
        ligolo_auto._wait_routes(_Pending(), "ligolo", ["10.10.0.0/24"], timeout=0)
