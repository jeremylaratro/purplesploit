"""Validation web service S1 (01DEC2026): the HTTP surface over the validation
engine. Auth is enforced; the registry/IOC/creds contracts hold; a technique run and
discover pass the engine result through WITHOUT leaking a secret (no underscore-prefixed
key, e.g. a stray _reveal, reaches a response body); config validation rejects a body
without domain/dc_ip. The engine is mocked so no live DC/toolchain is needed."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from purplesploit.services import validation_api as va

TOKEN = "t" * 20
AUTH = {"Authorization": "Bearer " + TOKEN}


@pytest.fixture
def client(tmp_path):
    app = va.build_validation_app(api_token=TOKEN, data_dir=str(tmp_path))
    return TestClient(app)


# ---- fakes for the engine-executing paths ---------------------------------------
class _FakeCtx:
    def __init__(self):
        self._private_errors = []
        self.on_capabilities = None


class _FakeOrch:
    def __init__(self, cfg, confirmer=None):
        self.context = _FakeCtx()

    def score(self, outcomes):
        return {"scored": False}

    def discover(self, targets, **kw):
        # includes a private key that must be stripped before it reaches HTTP
        return {"schema": "discover.v1", "exploited": False, "ok": True,
                "_private": "do-not-leak", "targets": list(targets)}


class _FakeEdge:
    technique = "KERBEROAST"

    def run(self, ctx, finding, params):
        return {"schema": "proof.v1", "complete": True, "technique": self.technique,
                "_reveal": ["TOP-SECRET-krb5tgs"]}      # must never reach the body


@pytest.fixture
def mocked_engine(monkeypatch):
    monkeypatch.setattr(va, "ValidationOrchestrator", _FakeOrch)
    monkeypatch.setattr(va, "get_executor", lambda t: _FakeEdge())
    monkeypatch.setattr(va, "finding_from_inputs",
                        lambda ctx, edge, target, params: SimpleNamespace(finding_id="f1"))
    monkeypatch.setattr(va, "is_implemented", lambda t: True)


# ---- auth -----------------------------------------------------------------------
def test_auth_required(client):
    assert client.get("/api/v1/validation/techniques").status_code == 401
    assert client.post("/api/v1/validation/discover", json={}).status_code == 401
    assert client.get("/healthz").status_code == 200           # health is public


def test_token_too_short_is_rejected(tmp_path):
    with pytest.raises(RuntimeError):
        va.build_validation_app(api_token="short", data_dir=str(tmp_path))


# ---- read-only contracts --------------------------------------------------------
def test_techniques_lists_registry_with_target_params(client):
    body = client.get("/api/v1/validation/techniques", headers=AUTH).json()
    assert body["count"] == len(body["techniques"]) > 20
    by = {t["technique"]: t for t in body["techniques"]}
    assert by["KERBEROAST"]["target_param"] == "principal"
    assert by["RBCD"]["target_param"] == "delegate_to"


def test_ioc_and_ready(client):
    assert client.get("/api/v1/validation/ioc", headers=AUTH).status_code == 200
    r = client.get("/readyz").json()
    assert r["status"] == "ready" and r["techniques"] > 0


def test_creds_list_is_empty_and_masked(client):
    r = client.post("/api/v1/validation/creds/list", json={}, headers=AUTH)
    assert r.status_code == 200 and r.json() == {"credentials": []}


# ---- run / discover: contract + secret safety -----------------------------------
def test_run_unknown_technique_is_404(client):
    r = client.post("/api/v1/validation/run/NOT-A-TECH",
                    json={"domain": "d.local", "dc_ip": "10.0.0.1"}, headers=AUTH)
    assert r.status_code == 404


def test_run_requires_domain_and_dc_ip(client, mocked_engine):
    r = client.post("/api/v1/validation/run/KERBEROAST", json={}, headers=AUTH)
    assert r.status_code == 422


def test_run_returns_receipt_without_leaking_secret(client, mocked_engine):
    r = client.post("/api/v1/validation/run/KERBEROAST",
                    json={"domain": "d.local", "dc_ip": "10.0.0.1", "target": "svc"},
                    headers=AUTH)
    assert r.status_code == 200
    body = r.json()
    assert body["technique"] == "KERBEROAST" and body["complete"] is True
    assert "_reveal" not in body["receipt"]                    # stripped
    assert "TOP-SECRET-krb5tgs" not in r.text                  # no secret anywhere in the body


def test_discover_strips_private_keys(client, mocked_engine):
    r = client.post("/api/v1/validation/discover",
                    json={"domain": "d.local", "dc_ip": "10.0.0.1", "targets": ["h1"]},
                    headers=AUTH)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["targets"] == ["h1"]
    assert "_private" not in body and "do-not-leak" not in r.text


def test_dashboard_served_publicly_with_ui_csp(client):
    # The UI shell has no secrets: it is served at / WITHOUT a token, with a CSP that
    # permits its own inline script (the strict API CSP would block the dashboard).
    r = client.get("/")
    assert r.status_code == 200
    assert "PurpleSploit" in r.text and "/api/v1/validation" in r.text
    csp = r.headers.get("content-security-policy", "")
    assert "script-src 'self' 'unsafe-inline'" in csp and "connect-src 'self'" in csp
    assert client.get("/favicon.ico").status_code == 204


def test_dashboard_is_shell_only_no_secret_endpoints_inlined(client):
    # The shell must not embed a token or call a reveal path; data comes from the
    # token-protected API at runtime.
    body = client.get("/").text
    assert "Bearer " not in body or "'Bearer '+t" in body     # only the JS concat, no literal token
    assert "reveal" not in body.lower()


def test_config_builder_maps_whitelisted_fields(tmp_path):
    svc = va.ValidationService(str(tmp_path))
    cfg = svc._config({"domain": "d.local", "dc_ip": "10.0.0.1", "dns_server": "10.0.0.1",
                       "username": "op", "allow_destructive": True, "evil": "ignored"},
                      subdir="x")
    assert cfg.domain == "d.local" and cfg.dns_server == "10.0.0.1"
    assert cfg.username == "op" and cfg.allow_destructive is True
    assert not hasattr(cfg, "evil")                            # unknown field dropped
