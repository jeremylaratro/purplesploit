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
    assert _sec(tmp_path).origin_allowed(origin, host, "http") is ok


def test_bind_host_wildcards_and_other_hosts_are_not_origins(tmp_path):
    sec = _sec(tmp_path, allowed_hosts=("lab.example", "0.0.0.0", ""))
    assert sec.origin_allowed("http://lab.example:5100", None, "http")
    assert not sec.origin_allowed("http://0.0.0.0:5100", None, "http")   # a wildcard bind is not an origin
    assert not sec.origin_allowed("http://other.example:5100", None, "http")


# ---- MEDIUM-1: the bind-host and same-host IP-literal branches are SCHEME-bound ----------
# http://h and https://h are distinct browser origins; port-insensitivity is kept.
@pytest.mark.parametrize("origin, request_scheme, host, ok", [
    ("http://lab.example:5100", "http", None, True),             # bind host, same scheme (any port)
    ("https://lab.example", "https", None, True),
    ("https://lab.example:5100", "http", None, False),           # http bind, https Origin
    ("http://lab.example:5100", "https", None, False),           # https bind, http Origin
    (f"http://{LAN}:5100", "http", f"{LAN}:5100", True),         # same-host IP literal, same scheme
    (f"https://{LAN}:5100", "http", f"{LAN}:5100", False),       # http server, https Origin
    (f"http://{LAN}:5100", "https", f"{LAN}:5100", False),       # https server, http Origin
    (f"http://{LAN}:5100", None, f"{LAN}:5100", False),          # no trusted scheme => cannot prove
    ("http://lab.example:5100", "", None, False),
])
def test_bind_host_and_ip_literal_branches_require_the_request_scheme(tmp_path, origin, request_scheme, host, ok):
    sec = _sec(tmp_path, allowed_hosts=("lab.example",))
    assert sec.origin_allowed(origin, host, request_scheme) is ok


def test_configured_origins_stay_scheme_strict_regardless_of_request_scheme(tmp_path):
    sec = _sec(tmp_path)
    assert sec.origin_allowed("http://localhost:9", None, "https") is True   # configured http origin
    assert sec.origin_allowed("https://localhost:9", None, "http") is False  # https is not configured


@pytest.mark.parametrize("base, origin, status", [
    ("http://lab.example", "http://lab.example:5100", 200),
    ("http://lab.example", "https://lab.example", 403),          # http bind + https Origin
    ("https://lab.example", "https://lab.example", 200),
    ("https://lab.example", "http://lab.example", 403),          # https bind + http Origin (reverse)
    (f"http://{LAN}:5100", f"https://{LAN}:5100", 403),          # same-host IP literal, scheme flipped
    (f"https://{LAN}:5100", f"http://{LAN}:5100", 403),
    (f"https://{LAN}:5100", f"https://{LAN}:5100", 200),
])
def test_secure_app_enforces_scheme_on_bind_host_and_same_host_origins(tmp_path, base, origin, status):
    """End to end through the middleware: the effective request scheme is the one the
    server was actually reached on (ASGI scope scheme)."""
    app = va.build_validation_app(api_token=TOKEN, data_dir=str(tmp_path), bind_host="lab.example")
    client = TestClient(app, base_url=base)
    r = client.get("/api/v1/validation/techniques", headers=dict(AUTH, Origin=origin))
    assert r.status_code == status, r.text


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
    # `Bearer`, never `Basic`: a Basic challenge would make a browser prompt for (and then
    # ambiently re-send) a credential.
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")
    assert "Basic" not in r.headers["www-authenticate"]
    assert c.get("/reports", headers=AUTH).status_code == 200                       # Bearer
    assert c.get("/reports", headers={"X-API-Key": TOKEN}).status_code == 200      # API key
    basic = "Basic " + base64.b64encode(b"operator:" + TOKEN.encode()).decode()
    assert c.get("/reports", headers={"Authorization": basic}).status_code == 401  # HIGH-1: no Basic
    assert c.get("/reports", headers={"Authorization": "Bearer wrong-token-value-1"}).status_code == 401
    monkeypatch.delenv("PURPLESPLOIT_API_TOKEN")
    assert c.get("/reports").status_code == 503                   # fail closed: secure but no token


def test_dashboard_secure_mode_has_no_ambient_credential_csrf_path(monkeypatch):
    """HIGH-1: a foreign page can fire a cross-origin SIMPLE POST at a mutation route and the
    browser will attach any ambient credential (HTTP Basic after a prompt, cookies). Secure
    mode therefore accepts ONLY headers a browser never adds on its own, so such a request
    is refused before the route runs."""
    import base64
    from purplesploit.web import dashboard
    touched = []

    class _Session:
        def query(self, *a, **k):
            touched.append("query")
            return self

        def filter(self, *a, **k):
            return self

        def first(self):
            return object()

        def all(self):
            return []

        def delete(self, obj):
            touched.append("delete")

        def commit(self):
            touched.append("commit")

        def close(self):
            pass

    fake_db = SimpleNamespace(get_credentials_session=lambda: _Session(),
                              get_targets_session=lambda: _Session())
    monkeypatch.setattr(dashboard, "db_manager", fake_db)
    monkeypatch.setattr(dashboard, "SECURE", True)
    monkeypatch.setenv("PURPLESPLOIT_API_TOKEN", TOKEN)
    c = TestClient(dashboard.app, follow_redirects=False)
    foreign = {"Origin": "https://evil.invalid", "Content-Type": "application/x-www-form-urlencoded"}
    basic = "Basic " + base64.b64encode(b"operator:" + TOKEN.encode()).decode()
    for path in ("/credentials/delete/0", "/targets/delete/10.0.0.5"):
        for ambient in ({}, {"Authorization": basic}, {"Cookie": "session=abc; token=" + TOKEN}):
            r = c.post(path, headers=dict(foreign, **ambient))
            assert r.status_code == 401, (path, ambient)
            assert "Bearer" in r.headers["www-authenticate"]
    assert touched == []                                           # no mutation was attempted
    # Positive control: the same route IS reachable with the header token (a client that
    # sets Authorization/X-API-Key explicitly - which a cross-site form cannot).
    ok = c.post("/credentials/delete/0", headers=dict(foreign, **AUTH))
    assert ok.status_code == 303 and "delete" in touched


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


# ---- M4: as_cred validation + resolution + typed fields (discover) ----------------------
class _SpyOrch:
    calls: list = []
    cfgs: list = []

    def __init__(self, cfg, confirmer=None):
        type(self).cfgs.append(cfg)
        self.context = SimpleNamespace(_private_errors=[], on_capabilities=None)

    def discover(self, targets, **kw):
        type(self).calls.append(kw)
        return {"schema": "discover.v1", "discovery": [], "proposals": [], "summary": {}}


@pytest.fixture
def spy(monkeypatch):
    _SpyOrch.calls, _SpyOrch.cfgs = [], []
    monkeypatch.setattr(va, "ValidationOrchestrator", _SpyOrch)
    return _SpyOrch


def _discover(client, **body):
    base = {"domain": "corp.local", "dc_ip": "10.0.0.1"}
    base.update(body)
    return client.post("/api/v1/validation/discover", json=base)


def _seed(client, user="alice", domain="corp.local", secret="s3cret-from-store"):
    r = client.post("/api/v1/validation/creds/add",
                    json={"user": user, "domain": domain, "secret": secret})
    assert r.status_code == 201, r.text


@pytest.mark.parametrize("as_cred", ["@corp.local", "", "   ", "@", "a b@corp.local", "alice@", "a/b@d.local", None])
def test_discover_rejects_malformed_as_cred_before_anything_runs(insecure_client, spy, as_cred):
    body = {"proposals": True}
    if as_cred is not None:
        body["as_cred"] = as_cred
    r = _discover(insecure_client, **body)
    assert r.status_code == 422 and "as_cred" in r.json()["detail"]
    assert spy.calls == [] and spy.cfgs == []                     # the scan never started


@pytest.mark.parametrize("as_cred", ["3", "alice@corp.local", "alice", "svc_sql$@corp.local", "0"])
def test_discover_rejects_a_well_formed_selector_that_resolves_to_nothing(insecure_client, spy, as_cred):
    """MEDIUM-2: syntax is not resolution. With an EMPTY credential store no selector can
    resolve, so nothing may run and no proposal may be written."""
    r = _discover(insecure_client, proposals=True, as_cred=as_cred, username="alice", password="pw")
    assert r.status_code == 422 and "as_cred_not_found" in r.json()["detail"]
    assert spy.calls == [] and spy.cfgs == []


def test_discover_selector_not_in_a_populated_store_is_also_rejected(insecure_client, spy):
    _seed(insecure_client)
    for selector in ("bob", "bob@corp.local", "alice@other.local", "5"):
        r = _discover(insecure_client, proposals=True, as_cred=selector)
        assert r.status_code == 422 and "as_cred_not_found" in r.json()["detail"], selector
    assert spy.calls == []


def test_discover_ambiguous_selector_is_rejected(insecure_client, spy):
    _seed(insecure_client, domain="corp.local")
    _seed(insecure_client, domain="other.local")
    r = _discover(insecure_client, proposals=True, as_cred="alice")
    assert r.status_code == 422 and "as_cred_ambiguous" in r.json()["detail"]
    assert spy.calls == []
    assert _discover(insecure_client, proposals=True, as_cred="alice@other.local").status_code == 200


@pytest.mark.parametrize("as_cred", ["alice@corp.local", "alice", "ALICE", "0"])
def test_discover_resolves_the_selector_and_runs_under_the_stored_identity(insecure_client, spy, as_cred):
    _seed(insecure_client)
    r = _discover(insecure_client, proposals=True, as_cred=as_cred)
    assert r.status_code == 200
    assert spy.calls[-1]["proposal_selector"] == as_cred
    ran_as = spy.cfgs[-1]
    assert (ran_as.username, ran_as.domain, ran_as.password) == ("alice", "corp.local", "s3cret-from-store")
    assert r.json()["acting_as"] == "alice@corp.local"
    assert "s3cret-from-store" not in r.text                       # the secret is never echoed


def test_discover_form_identity_does_not_override_the_resolved_credential(insecure_client, spy):
    _seed(insecure_client)
    r = _discover(insecure_client, proposals=True, as_cred="alice@corp.local",
                  username="mallory", password="mallory-pw", nt_hash="b" * 32)
    ran_as = spy.cfgs[-1]
    assert (ran_as.username, ran_as.password, ran_as.nt_hash) == ("alice", "s3cret-from-store", None)
    assert any("mallory" in w and "ignored" in w for w in r.json()["warnings"])


def test_discover_without_proposals_ignores_as_cred(insecure_client, spy):
    assert _discover(insecure_client, as_cred="@corp.local").status_code == 200
    assert spy.calls[-1]["proposal_selector"] is None


def test_discover_warns_on_username_without_secret(insecure_client, spy):
    warn = _discover(insecure_client, username="alice").json()["warnings"]
    assert len(warn) == 1 and "UNAUTHENTICATED" in warn[0] and "alice" in warn[0]
    assert len(_discover(insecure_client, username="alice", password="").json()["warnings"]) == 1
    assert len(_discover(insecure_client, username="alice", password=None).json()["warnings"]) == 1
    assert "warnings" not in _discover(insecure_client, username="alice", password="pw").json()
    assert "warnings" not in _discover(insecure_client, username="alice", nt_hash="a" * 32).json()
    assert "warnings" not in _discover(insecure_client, username="alice", use_kerberos_cache=True).json()
    assert "warnings" not in _discover(insecure_client).json()                  # anonymous, no user


@pytest.mark.parametrize("field, value", [
    ("password", {"x": 1}), ("password", ["pw"]), ("password", 12345), ("password", True),
    ("nt_hash", {"a": "b"}), ("aes_key", ["k"]),
    ("use_kerberos_cache", "false"), ("use_kerberos_cache", "true"), ("use_kerberos_cache", 1),
    ("authorized", "no"), ("allow_destructive", "false"), ("collect_creds", 0),
    ("tool_timeout_s", "30"), ("tool_timeout_s", True), ("share_max_files", 1.5),
    ("extra_targets", "10.0.0.2"), ("extra_targets", [1, 2]),
    ("username", ["alice"]), ("domain", 7), ("dc_ip", ["10.0.0.1"]),
    ("share_protocol", "ftp"), ("share_access_mode", "mount-all"),
    ("proposals", "false"), ("bloodhound_rescan", "false"), ("targets", "10.0.0.2"),
    ("scope_domain", ["x"]), ("bloodhound_zip", 5), ("as_cred", ["alice"]),
])
def test_discover_rejects_wrong_typed_fields_instead_of_coercing(insecure_client, spy, field, value):
    """MEDIUM-2: `password: {"x": 1}` / `use_kerberos_cache: "false"` are truthy and used to
    suppress the empty-secret warning (and change what runs). They are rejected outright."""
    r = _discover(insecure_client, **{"username": "alice", field: value})
    assert r.status_code == 422, r.text
    assert field in r.json()["detail"] and ("field_type_invalid" in r.json()["detail"]
                                            or "field_value_invalid" in r.json()["detail"])
    assert spy.calls == [] and spy.cfgs == []


def test_wrong_typed_secret_cannot_suppress_the_no_secret_warning(insecure_client, spy):
    for bad in ({"password": {"x": 1}}, {"use_kerberos_cache": "false"}):
        r = _discover(insecure_client, username="alice", **bad)
        assert r.status_code == 422                                 # not 200-without-warning
    assert spy.calls == []
    ok = _discover(insecure_client, username="alice", use_kerberos_cache=False)
    assert ok.status_code == 200 and "UNAUTHENTICATED" in ok.json()["warnings"][0]


def test_other_endpoints_reject_wrong_typed_bodies_too(insecure_client):
    c = insecure_client
    base = {"domain": "corp.local", "dc_ip": "10.0.0.1"}
    assert c.post("/api/v1/validation/jobs/run/KERBEROAST", json=dict(base, password={"x": 1})).status_code == 422
    assert c.post("/api/v1/validation/jobs/run/KERBEROAST", json=dict(base, params="x")).status_code == 422
    assert c.post("/api/v1/validation/run/KERBEROAST", json=dict(base, target=["a"])).status_code == 422
    assert c.post("/api/v1/validation/autopwn", json=dict(base, max_hops="9")).status_code == 422
    assert c.post("/api/v1/validation/autopwn", json=dict(base, max_time=True)).status_code == 422
    assert c.post("/api/v1/validation/adcs/inventory", json=dict(base, vulnerable_only="false")).status_code == 422
    assert c.post("/api/v1/validation/creds/add", json={"user": ["a"], "domain": "d.local", "secret": "x"}).status_code == 422
    assert c.post("/api/v1/validation/creds/list", json={"domain": 5}).status_code == 422
    assert c.get("/api/v1/validation/jobs").json() == {"jobs": []}   # a rejected body never became a job


# ---- M2 / HIGH-2: a failed job's PUBLIC error is allowlist-gated, not scrubbed ------------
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


def _run_job(client, **extra):
    body = {"domain": "d.local", "dc_ip": "10.0.0.1"}
    body.update(extra)
    jid = client.post("/api/v1/validation/jobs/run/KERBEROAST", json=body).json()["id"]
    return _wait_terminal(client, jid)


def test_known_public_error_message_is_surfaced_in_snapshot_and_list(insecure_client, monkeypatch):
    from purplesploit.validation.inputs import InputError
    _fail_with(monkeypatch, InputError("missing_required_params: principal"))
    s = _run_job(insecure_client)
    assert s["status"] == "failed" and s["result"] is None
    assert s["error"] == "missing_required_params: principal"        # the REAL, actionable message
    listed = insecure_client.get("/api/v1/validation/jobs").json()["jobs"]
    assert [j["error"] for j in listed if j["id"] == s["id"]] == [s["error"]]


@pytest.mark.parametrize("exc_factory", [
    lambda: __import__("purplesploit.validation.proposals", fromlist=["x"]).ProposalError("proposal_stale"),
    lambda: __import__("purplesploit.validation.identity", fromlist=["x"]).CredentialScopeError("as_cred_not_found"),
    lambda: va.PublicError("credential_index_invalid"),
])
def test_every_allowlisted_error_type_surfaces_its_code(insecure_client, monkeypatch, exc_factory):
    exc = exc_factory()
    _fail_with(monkeypatch, exc)
    assert _run_job(insecure_client)["error"] == str(exc)


def test_short_password_in_an_arbitrary_exception_never_reaches_the_public_job(insecure_client, monkeypatch, caplog):
    """HIGH-2: the old denylist skipped secrets < 3 chars (and nested / exception-born ones),
    so a password 'pw' survived verbatim. The public error is now a class-only code."""
    import logging
    _fail_with(monkeypatch, RuntimeError("ldap bind failed for alice with pw (connection refused)"))
    with caplog.at_level(logging.WARNING, logger="purplesploit.validation.jobs"):
        s = _run_job(insecure_client, username="alice", password="pw")
    assert s["status"] == "failed"
    assert s["error"] == "internal_error: RuntimeError (details are in the server log)"
    for surface in (str(s), insecure_client.get("/api/v1/validation/jobs").text,
                    insecure_client.get(f"/api/v1/validation/jobs/{s['id']}").text,
                    insecure_client.get(f"/api/v1/validation/jobs/{s['id']}/stream").text):
        assert "pw" not in surface.replace("password", "").replace("pwd", ""), surface[:200]
        assert "connection refused" not in surface and "ldap bind" not in surface
    # the detail is kept PRIVATELY (server log), best-effort redacted of the submitted secret
    log = "\n".join(r.getMessage() for r in caplog.records)
    assert "connection refused" in log and "RuntimeError" in log
    assert " with pw " not in log and "with ***" in log


@pytest.mark.parametrize("exc", [
    ValueError("target is required"),
    KeyError("password"),
    OSError("cannot open /home/op/.secrets/id_rsa passphrase=hunter2"),
    RuntimeError("Authorization: Bearer abc123"),
])
def test_non_allowlisted_exceptions_expose_only_the_class_name(insecure_client, monkeypatch, exc):
    _fail_with(monkeypatch, exc)
    s = _run_job(insecure_client)
    assert s["error"] == f"internal_error: {type(exc).__name__} (details are in the server log)"


def test_subclass_of_an_allowlisted_type_is_not_allowlisted(insecure_client, monkeypatch):
    """The allowlist is by EXACT type, so a subclass that might carry arbitrary text is not trusted."""
    from purplesploit.validation.inputs import InputError

    class Sneaky(InputError):
        pass

    _fail_with(monkeypatch, Sneaky("token=hunter2"))
    s = _run_job(insecure_client)
    assert "hunter2" not in s["error"] and s["error"].startswith("internal_error: Sneaky")


def test_param_validation_error_text_is_not_public(insecure_client, monkeypatch):
    from purplesploit.validation.recommend import ParamValidationError
    _fail_with(monkeypatch, ParamValidationError("new_password: 'Sup3r-S3cret' fails policy"))
    s = _run_job(insecure_client)
    assert "Sup3r-S3cret" not in s["error"] and s["error"].startswith("internal_error: ParamValidationError")


def test_nested_param_secret_and_exception_born_secret_stay_out_of_the_public_error(insecure_client, monkeypatch):
    _fail_with(monkeypatch, RuntimeError("bad ticket ZZ9-minted-inside-the-exception and nested-pass"))
    s = _run_job(insecure_client, params={"new_password": "nested-pass"})
    assert "ZZ9" not in s["error"] and "nested-pass" not in s["error"]
    assert "ZZ9" not in insecure_client.get("/api/v1/validation/jobs").text


def test_sync_run_endpoint_only_echoes_allowlisted_error_text(insecure_client, monkeypatch):
    from purplesploit.validation.inputs import InputError
    _fail_with(monkeypatch, ValueError("bind failed for alice with pw"))
    r = insecure_client.post("/api/v1/validation/run/KERBEROAST",
                             json={"domain": "d.local", "dc_ip": "10.0.0.1", "password": "pw"})
    assert r.status_code == 422 and "pw" not in r.text.replace("password", "")
    assert "details are in the server log" in r.json()["detail"]
    _fail_with(monkeypatch, InputError("missing_required_params: principal"))
    r = insecure_client.post("/api/v1/validation/run/KERBEROAST", json={"domain": "d.local", "dc_ip": "10.0.0.1"})
    assert r.status_code == 422 and r.json()["detail"] == "missing_required_params: principal"


def test_failed_job_public_error_is_bounded_and_one_line(insecure_client, monkeypatch):
    _fail_with(monkeypatch, va.PublicError("line one\nline two " + "x" * 2000))
    s = _run_job(insecure_client)
    assert "\n" not in s["error"] and len(s["error"]) < 450 and s["error"].endswith("...")


# ---- standalone dashboard shell (GET / on the validation app) works with no token --------
def test_standalone_dashboard_shell_is_token_optional_and_shows_job_errors():
    from purplesploit.services.validation_ui import DASHBOARD_HTML as ui
    assert "enter the API token first" not in ui                   # no longer a hard requirement
    assert "if(t) hd['Authorization']='Bearer '+t" in ui           # token only when entered
    assert "if(st) sh['Authorization']" in ui                      # SSE stream too
    assert "\nloadTechniques();" in ui and "if(token()) loadTechniques()" not in ui   # M3
    assert "if(s.error)" in ui and "E(s.error)" in ui                # M2: the (escaped) failure message
