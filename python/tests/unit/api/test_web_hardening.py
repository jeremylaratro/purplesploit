"""Web hardening (02DEC2026): insecure-by-default web surfaces with opt-in --secure, the
"Origin is not allowed" fix (port-ignoring scheme+host match that still rejects a
genuinely foreign origin), and the Stream-Q web bugs M2 (real job-failure message),
M4 (unresolvable as_cred / empty-secret warning). The engine is mocked."""
from __future__ import annotations

import os
import sys
from types import SimpleNamespace
from unittest import mock

import pytest
from fastapi.testclient import TestClient

from purplesploit.services import validation_api as va
from purplesploit.services.security import (
    ApplicationSecurity, SecurityAuditLog, SecurityConfig, TokenAuthority,
    insecure_banner, resolve_insecure)

TOKEN = "t" * 20
AUTH = {"Authorization": "Bearer " + TOKEN}
LAN = "192.168.1.5"


# ---- resolve_insecure: the default + every way to turn auth back on ---------------------
@pytest.mark.parametrize("kwargs, env, expected", [
    ({}, {}, True),                                              # DEFAULT: insecure, no token
    ({"secure": True}, {}, False),                               # --secure
    ({}, {"PURPLESPLOIT_SECURE": "1"}, False),                   # env opt-in
    ({}, {"PURPLESPLOIT_INSECURE": "0"}, False),                 # explicit off
    ({}, {"PURPLESPLOIT_INSECURE": "1"}, True),
    ({}, {"PURPLESPLOIT_API_TOKEN": TOKEN}, False),              # configured token => auth on
    ({"insecure": True}, {"PURPLESPLOIT_API_TOKEN": TOKEN}, True),   # explicit flag wins over token env
    ({"secure": True, "insecure": True}, {}, False),             # fail-safe: secure wins
    ({}, {"PURPLESPLOIT_SECURE": "1", "PURPLESPLOIT_INSECURE": "1"}, False),
])
def test_resolve_insecure_matrix(kwargs, env, expected):
    assert resolve_insecure(env=env, **kwargs) is expected


def test_insecure_banner_is_loud_and_flags_non_loopback():
    loud = insecure_banner("0.0.0.0", 5100, "validation web service")
    assert "NO AUTHENTICATION" in loud and "0.0.0.0:5100" in loud and "NOT loopback" in loud
    assert "NOT loopback" not in insecure_banner("127.0.0.1", 5100)


# ---- Origin matching (security.py) -------------------------------------------------------
def _sec(tmp_path, **cfg):
    return ApplicationSecurity(SecurityConfig(secure_cookies=False, **cfg),
                               TokenAuthority(TOKEN), audit=SecurityAuditLog(tmp_path / "a.jsonl"))


@pytest.mark.parametrize("origin, host, ok", [
    ("http://localhost", None, True),                            # the old port-less default still works
    ("http://localhost:5100", None, True),                       # ...and now ANY port does
    ("http://127.0.0.1:5099", "127.0.0.1:5099", True),
    ("http://[::1]:5100", None, True),
    (f"http://{LAN}:5100", f"{LAN}:5100", True),                 # LAN IP, same host as the request
    (f"http://{LAN}:5100", "10.9.9.9:5100", False),              # a different LAN host is cross-site
    (f"http://{LAN}:5100", None, False),                         # not configured, no Host proof
    ("https://evil.invalid", "127.0.0.1:5100", False),           # genuinely foreign
    ("http://evil.invalid:5100", "evil.invalid:5100", False),    # DNS name == Host is NOT trusted (rebinding)
    ("https://localhost:5100", None, False),                     # configured origins are scheme-strict
    ("null", None, False), ("file://", None, False), ("", None, False), ("http://", None, False),
    ("http://localhost:notaport", None, False),
    ("http://localhost.evil.invalid", None, False),              # suffix confusion
])
def test_origin_allowed_matches_scheme_and_host_ignoring_port(tmp_path, origin, host, ok):
    assert _sec(tmp_path).origin_allowed(origin, host) is ok


def test_bind_host_is_accepted_on_either_scheme_but_wildcards_are_not(tmp_path):
    sec = _sec(tmp_path, allowed_hosts=("lab.example", "0.0.0.0", ""))
    assert sec.origin_allowed("http://lab.example:5100") and sec.origin_allowed("https://lab.example")
    assert not sec.origin_allowed("http://0.0.0.0:5100")         # a wildcard bind is not an origin
    assert not sec.origin_allowed("http://other.example:5100")


# ---- validation app: secure mode (token + Origin guard) ---------------------------------
@pytest.fixture
def secure_client(tmp_path):
    return TestClient(va.build_validation_app(api_token=TOKEN, data_dir=str(tmp_path)))


@pytest.mark.parametrize("origin, host", [
    ("http://127.0.0.1:5099", None),
    ("http://localhost:8123", None),
    (f"http://{LAN}:5100", f"{LAN}:5100"),
])
def test_secure_mode_accepts_origin_with_port_and_matching_host(secure_client, origin, host):
    headers = dict(AUTH, Origin=origin)
    if host:
        headers["Host"] = host
    assert secure_client.get("/api/v1/validation/techniques", headers=headers).status_code == 200


@pytest.mark.parametrize("origin, host", [
    ("https://evil.invalid", None),
    ("http://evil.invalid:5100", "evil.invalid:5100"),
    (f"http://{LAN}:5100", None),                                 # LAN origin with no matching Host
    ("null", None),
])
def test_secure_mode_still_rejects_foreign_origin(secure_client, origin, host):
    headers = dict(AUTH, Origin=origin)
    if host:
        headers["Host"] = host
    r = secure_client.get("/api/v1/validation/techniques", headers=headers)
    assert r.status_code == 403 and "Origin" in r.json()["detail"]


def test_secure_mode_bind_host_is_honoured(tmp_path):
    client = TestClient(va.build_validation_app(api_token=TOKEN, data_dir=str(tmp_path),
                                                bind_host="lab.example"))
    ok = client.get("/api/v1/validation/techniques", headers=dict(AUTH, Origin="http://lab.example:5100"))
    bad = client.get("/api/v1/validation/techniques", headers=dict(AUTH, Origin="http://lab2.example:5100"))
    assert ok.status_code == 200 and bad.status_code == 403


# ---- validation app: insecure (default) mode --------------------------------------------
@pytest.fixture
def insecure_client(tmp_path):
    return TestClient(va.build_validation_app(insecure=True, data_dir=str(tmp_path)))


def test_insecure_mode_needs_no_token_and_skips_origin_and_csrf(insecure_client):
    c = insecure_client
    assert c.get("/api/v1/validation/techniques").status_code == 200           # no Authorization
    for origin in ("http://127.0.0.1:5099", f"http://{LAN}:5100", "https://anything.invalid"):
        assert c.get("/api/v1/validation/ioc", headers={"Origin": origin}).status_code == 200, origin
    # a state-changing call with a (foreign) Origin and no CSRF token is NOT blocked
    r = c.post("/api/v1/validation/creds/list", json={}, headers={"Origin": f"http://{LAN}:5100"})
    assert r.status_code == 200 and r.json() == {"credentials": []}
    assert c.get("/readyz").json()["auth"] == "none"
    assert "PurpleSploit" in c.get("/").text                                   # dashboard still served


def test_default_build_is_insecure_and_secure_opt_in_is_fail_closed(tmp_path, monkeypatch):
    for name in ("PURPLESPLOIT_API_TOKEN", "PURPLESPLOIT_SECURE", "PURPLESPLOIT_INSECURE"):
        monkeypatch.delenv(name, raising=False)
    app = va.build_validation_app(data_dir=str(tmp_path / "d1"))
    assert app.state.insecure is True and TestClient(app).get("/api/v1/validation/ioc").status_code == 200
    with pytest.raises(RuntimeError, match="PURPLESPLOIT_API_TOKEN is required"):
        va.build_validation_app(insecure=False, data_dir=str(tmp_path / "d2"))   # --secure, no token
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", TOKEN)                           # a token => auth ON
    app3 = va.build_validation_app(data_dir=str(tmp_path / "d3"))
    assert app3.state.insecure is False
    assert TestClient(app3).get("/api/v1/validation/ioc").status_code == 401


def test_main_default_warns_loudly_and_secure_without_token_exits(tmp_path, monkeypatch, capsys):
    for name in ("PURPLESPLOIT_API_TOKEN", "PURPLESPLOIT_SECURE", "PURPLESPLOIT_INSECURE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PURPLESPLOIT_DATA_DIR", str(tmp_path))
    started = []
    monkeypatch.setattr("uvicorn.run", lambda app, **k: started.append((app, k)))
    va.main([])
    err = capsys.readouterr().err
    assert "NO AUTHENTICATION" in err and "127.0.0.1:5100" in err
    app, kw = started[-1]
    assert app.state.insecure is True and kw["host"] == "127.0.0.1" and kw["port"] == 5100
    with pytest.raises(SystemExit) as exc:
        va.main(["--secure"])                                     # re-enable auth: needs a token
    assert exc.value.code == 2 and "PURPLESPLOIT_API_TOKEN" in capsys.readouterr().err
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", TOKEN)
    va.main(["--secure", "--host", "0.0.0.0", "--port", "5111"])
    assert started[-1][0].state.insecure is False and started[-1][1]["port"] == 5111
    assert "INSECURE" not in capsys.readouterr().err
    va.main(["--insecure"])                                       # explicit flag beats the token env
    assert started[-1][0].state.insecure is True


# ---- purplesploit-web (web/dashboard.py): insecure default, opt-in --secure --------------
def test_dashboard_is_open_by_default_and_token_gated_when_secure(monkeypatch):
    import base64
    from purplesploit.web import dashboard
    c = TestClient(dashboard.app)
    monkeypatch.setattr(dashboard, "SECURE", False)
    assert c.get("/reports").status_code == 200                   # no token needed
    monkeypatch.setattr(dashboard, "SECURE", True)
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", TOKEN)
    r = c.get("/reports")
    assert r.status_code == 401 and "Basic" in r.headers["www-authenticate"]
    assert c.get("/reports", headers=AUTH).status_code == 200                       # Bearer
    assert c.get("/reports", headers={"X-API-Key": TOKEN}).status_code == 200      # API key
    basic = "Basic " + base64.b64encode(b"operator:" + TOKEN.encode()).decode()
    assert c.get("/reports", headers={"Authorization": basic}).status_code == 200  # browser prompt
    assert c.get("/reports", headers={"Authorization": "Bearer wrong-token-value-1"}).status_code == 401
    monkeypatch.delenv("PURPLESPLOIT_API_TOKEN")
    assert c.get("/reports").status_code == 503                   # fail closed: secure but no token


def test_dashboard_main_flags(monkeypatch, capsys):
    from purplesploit.web import dashboard
    started = []
    monkeypatch.setattr("uvicorn.run", lambda app, **k: started.append((app, k)))
    monkeypatch.setattr(dashboard, "SECURE", False)              # restored by monkeypatch
    for name in ("PURPLESPLOIT_API_TOKEN", "PURPLESPLOIT_SECURE", "PURPLESPLOIT_INSECURE"):
        monkeypatch.delenv(name, raising=False)
    dashboard.run([])
    assert "NO AUTHENTICATION" in capsys.readouterr().err
    assert dashboard.SECURE is False and started[-1][1]["port"] == 8000
    with pytest.raises(SystemExit) as exc:
        dashboard.run(["--secure"])
    assert exc.value.code == 2
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", TOKEN)
    dashboard.run(["--secure", "--port", "8123"])
    assert dashboard.SECURE is True and started[-1][1]["port"] == 8123


# ---- production service keeps the Origin fix, stays fail-closed -------------------------
def test_production_entry_accepts_bind_host_origin(tmp_path):
    from purplesploit.services.server import build_application
    app = build_application(api_token="production-fixture-token", data_dir=tmp_path,
                            agent_records={}, bind_host="lab.example")
    with TestClient(app) as client:
        h = {"Authorization": "Bearer production-fixture-token"}
        assert client.get("/api/v1/modules", headers=dict(h, Origin="http://lab.example:5000")).status_code == 200
        assert client.get("/api/v1/modules", headers=dict(h, Origin="http://127.0.0.1:5000")).status_code == 200
        assert client.get("/api/v1/modules", headers=dict(h, Origin="https://evil.invalid")).status_code == 403
        assert client.get("/api/v1/modules").status_code == 401                    # still token-gated


# ---- M4: as_cred validation + empty-secret warning (discover) ---------------------------
class _SpyOrch:
    calls: list = []

    def __init__(self, cfg, confirmer=None):
        self.context = SimpleNamespace(_private_errors=[], on_capabilities=None)

    def discover(self, targets, **kw):
        type(self).calls.append(kw)
        return {"schema": "discover.v1", "discovery": [], "proposals": [], "summary": {}}


@pytest.fixture
def spy(monkeypatch):
    _SpyOrch.calls = []
    monkeypatch.setattr(va, "ValidationOrchestrator", _SpyOrch)
    return _SpyOrch


def _discover(client, **body):
    base = {"domain": "corp.local", "dc_ip": "10.0.0.1"}
    base.update(body)
    return client.post("/api/v1/validation/discover", json=base)


@pytest.mark.parametrize("as_cred", ["@corp.local", "", "   ", "@", "a b@corp.local", "alice@", "a/b@d.local", None])
def test_discover_rejects_unresolvable_as_cred_before_anything_runs(insecure_client, spy, as_cred):
    body = {"proposals": True}
    if as_cred is not None:
        body["as_cred"] = as_cred
    r = _discover(insecure_client, **body)
    assert r.status_code == 422 and "as_cred" in r.json()["detail"]
    assert spy.calls == []                                        # the scan never started


@pytest.mark.parametrize("as_cred", ["alice@corp.local", "alice", "svc_sql$@corp.local", "3"])
def test_discover_accepts_resolvable_selectors(insecure_client, spy, as_cred):
    r = _discover(insecure_client, proposals=True, as_cred=as_cred, username="alice", password="pw")
    assert r.status_code == 200
    assert spy.calls[-1]["proposal_selector"] == as_cred


def test_discover_without_proposals_ignores_as_cred(insecure_client, spy):
    assert _discover(insecure_client, as_cred="@corp.local").status_code == 200
    assert spy.calls[-1]["proposal_selector"] is None


def test_discover_warns_on_username_without_secret(insecure_client, spy):
    warn = _discover(insecure_client, username="alice").json()["warnings"]
    assert len(warn) == 1 and "UNAUTHENTICATED" in warn[0] and "alice" in warn[0]
    assert "warnings" not in _discover(insecure_client, username="alice", password="pw").json()
    assert "warnings" not in _discover(insecure_client, username="alice", nt_hash="a" * 32).json()
    assert "warnings" not in _discover(insecure_client).json()                  # anonymous, no user


# ---- M2: a failed async job carries the REAL message (secrets scrubbed) ------------------
def _fail_with(monkeypatch, exc):
    class Edge:
        technique = "KERBEROAST"

        def run(self, ctx, finding, params):
            raise exc

    class Orch:
        def __init__(self, cfg, confirmer=None):
            self.context = SimpleNamespace(_private_errors=[], on_capabilities=None,
                                           runner=None, destructive_confirmer=None)

        def score(self, outcomes):
            return {}

    monkeypatch.setattr(va, "ValidationOrchestrator", Orch)
    monkeypatch.setattr(va, "get_executor", lambda t: Edge())
    monkeypatch.setattr(va, "finding_from_inputs",
                        lambda ctx, edge, target, params: SimpleNamespace(finding_id="f1"))
    monkeypatch.setattr(va, "is_implemented", lambda t: True)
    monkeypatch.setattr("purplesploit.services.validation_jobs.ValidationJobs.progress_runner",
                        staticmethod(lambda inner, job: inner))


def _wait_terminal(client, jid):
    import time
    for _ in range(100):
        s = client.get(f"/api/v1/validation/jobs/{jid}").json()
        if s["status"] in ("complete", "failed", "cancelled"):
            return s
        time.sleep(0.05)
    return s


def test_failed_job_surfaces_real_message_in_snapshot_and_list(insecure_client, monkeypatch):
    _fail_with(monkeypatch, ValueError("target is required: --target principal"))
    jid = insecure_client.post("/api/v1/validation/jobs/run/KERBEROAST",
                               json={"domain": "d.local", "dc_ip": "10.0.0.1"}).json()["id"]
    s = _wait_terminal(insecure_client, jid)
    assert s["status"] == "failed" and s["result"] is None
    assert s["error"] == "ValueError: target is required: --target principal"   # not just "ValueError"
    listed = insecure_client.get("/api/v1/validation/jobs").json()["jobs"]
    assert [j["error"] for j in listed if j["id"] == jid] == [s["error"]]


def test_failed_job_error_scrubs_submitted_secrets_and_is_bounded(insecure_client, monkeypatch):
    pw = "Sup3r-Secret-PW"
    _fail_with(monkeypatch, RuntimeError(f"auth failed for alice with {pw}\nstack " + "x" * 2000))
    jid = insecure_client.post("/api/v1/validation/jobs/run/KERBEROAST",
                               json={"domain": "d.local", "dc_ip": "10.0.0.1",
                                     "username": "alice", "password": pw}).json()["id"]
    s = _wait_terminal(insecure_client, jid)
    assert pw not in s["error"] and "***" in s["error"]
    assert "\n" not in s["error"] and len(s["error"]) < 450
    assert pw not in insecure_client.get("/api/v1/validation/jobs").text


# ---- standalone dashboard shell (GET / on the validation app) works with no token --------
def test_standalone_dashboard_shell_is_token_optional_and_shows_job_errors():
    from purplesploit.services.validation_ui import DASHBOARD_HTML as ui
    assert "enter the API token first" not in ui                   # no longer a hard requirement
    assert "if(t) hd['Authorization']='Bearer '+t" in ui           # token only when entered
    assert "if(st) sh['Authorization']" in ui                      # SSE stream too
    assert "\nloadTechniques();" in ui and "if(token()) loadTechniques()" not in ui   # M3
    assert "if(s.error)" in ui and "E(s.error)" in ui                # M2: the (escaped) failure message
