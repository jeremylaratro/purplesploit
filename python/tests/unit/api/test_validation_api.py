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


def test_dashboard_shell_embeds_no_literal_token_or_secret(client):
    # The shell carries no credentials: the only "Bearer" is the JS that concatenates
    # the operator-entered token at runtime. (Calling the reveal ENDPOINT is fine — it
    # is the explicit, authenticated action; the value comes from the API, not the HTML.)
    body = client.get("/").text
    import re
    assert "'Bearer '+t" in body                              # token concatenated at runtime...
    assert "if(t) hd['Authorization']" in body                # ...and only when one was entered
    assert not re.search(r"Bearer [A-Za-z0-9]{8,}", body)     # no hardcoded token in the shell


# ---- S2: async jobs, destructive-gate approval, secret reveal -------------------
class _JobRunner:
    def run(self, argv, **kw):
        return SimpleNamespace(returncode=0, stdout="ok", stderr="", error=None,
                               missing_tool=None, timed_out=False)


class _JobCtx:
    def __init__(self):
        self._private_errors = []
        self.on_capabilities = None
        self.runner = _JobRunner()
        self.destructive_confirmer = None


class _JobOrch:
    def __init__(self, cfg, confirmer=None):
        self.context = _JobCtx()

    def score(self, outcomes):
        return {"scored": False}


class _GatedEdge:
    technique = "GENERIC-ALL"

    def run(self, ctx, finding, params):
        ctx.runner.run(["impacket-secretsdump", "host"])          # -> a live step event
        ok = ctx.destructive_confirmer.confirm("reset_password", {"victim": "svc"})  # -> pause
        return {"schema": "proof.v1", "complete": ok, "technique": self.technique,
                "terminal_fact": None, "steps": [{"name": "reset_password", "ok": ok}], "errors": []}


@pytest.fixture
def gated_engine(monkeypatch):
    monkeypatch.setattr(va, "ValidationOrchestrator", _JobOrch)
    monkeypatch.setattr(va, "get_executor", lambda t: _GatedEdge())
    monkeypatch.setattr(va, "finding_from_inputs",
                        lambda ctx, edge, target, params: SimpleNamespace(finding_id="f1"))
    monkeypatch.setattr(va, "is_implemented", lambda t: True)


def _await_status(client, jid, wanted, tries=60):
    import time
    for _ in range(tries):
        s = client.get(f"/api/v1/validation/jobs/{jid}", headers=AUTH).json()
        if s["status"] in wanted:
            return s
        time.sleep(0.05)
    return s


def test_job_streams_step_then_pauses_at_gate_then_completes_on_approve(client, gated_engine):
    r = client.post("/api/v1/validation/jobs/run/GENERIC-ALL",
                    json={"domain": "d.local", "dc_ip": "10.0.0.1", "target": "svc"}, headers=AUTH)
    assert r.status_code == 202
    jid = r.json()["id"]
    s = _await_status(client, jid, {"awaiting_approval", "failed"})
    assert s["status"] == "awaiting_approval"
    kinds = [e["kind"] for e in s["events"]]
    assert "step" in kinds and "gate" in kinds                    # live step event + the gate
    assert s["pending_gate"]["op"] == "reset_password"
    assert client.post(f"/api/v1/validation/jobs/{jid}/approve",
                       json={"approve": True}, headers=AUTH).status_code == 200
    s = _await_status(client, jid, {"complete", "failed"})
    assert s["status"] == "complete"
    assert s["result"]["receipt"]["complete"] is True
    assert "TOP-SECRET" not in client.get(f"/api/v1/validation/jobs/{jid}", headers=AUTH).text


def test_job_gate_deny_yields_not_proven(client, gated_engine):
    jid = client.post("/api/v1/validation/jobs/run/GENERIC-ALL",
                      json={"domain": "d.local", "dc_ip": "10.0.0.1"}, headers=AUTH).json()["id"]
    _await_status(client, jid, {"awaiting_approval"})
    client.post(f"/api/v1/validation/jobs/{jid}/approve", json={"approve": False}, headers=AUTH)
    s = _await_status(client, jid, {"complete", "failed"})
    assert s["result"]["receipt"]["complete"] is False            # denied -> not proven


def test_gate_approval_requires_strict_boolean_true(client, gated_engine):
    # coercion guard: a truthy-but-not-true value (e.g. the string "false") must DENY,
    # never authorize the destructive op.
    jid = client.post("/api/v1/validation/jobs/run/GENERIC-ALL",
                      json={"domain": "d.local", "dc_ip": "10.0.0.1"}, headers=AUTH).json()["id"]
    _await_status(client, jid, {"awaiting_approval"})
    client.post(f"/api/v1/validation/jobs/{jid}/approve", json={"approve": "false"}, headers=AUTH)
    s = _await_status(client, jid, {"complete", "failed"})
    assert s["result"]["receipt"]["complete"] is False


def test_cancel_denies_pending_gate_and_blocks_late_approve(client, gated_engine):
    jid = client.post("/api/v1/validation/jobs/run/GENERIC-ALL",
                      json={"domain": "d.local", "dc_ip": "10.0.0.1"}, headers=AUTH).json()["id"]
    _await_status(client, jid, {"awaiting_approval"})
    assert client.post(f"/api/v1/validation/jobs/{jid}/cancel", headers=AUTH).status_code == 200
    s = _await_status(client, jid, {"complete", "failed", "cancelled"})
    assert s["result"]["receipt"]["complete"] is False        # cancel = deny, fail-closed
    # a late approve cannot flip a cancelled job
    assert client.post(f"/api/v1/validation/jobs/{jid}/approve",
                       json={"approve": True}, headers=AUTH).status_code == 409


def test_job_stream_endpoint_emits_sse(client, gated_engine):
    jid = client.post("/api/v1/validation/jobs/run/GENERIC-ALL",
                      json={"domain": "d.local", "dc_ip": "10.0.0.1"}, headers=AUTH).json()["id"]
    _await_status(client, jid, {"awaiting_approval"})
    client.post(f"/api/v1/validation/jobs/{jid}/approve", json={"approve": True}, headers=AUTH)
    body = client.get(f"/api/v1/validation/jobs/{jid}/stream", headers=AUTH).text
    assert "event: step" in body and "event: end" in body


def test_job_endpoints_404_and_auth(client):
    assert client.get("/api/v1/validation/jobs/nope", headers=AUTH).status_code == 404
    assert client.post("/api/v1/validation/jobs/run/NOPE",
                       json={"domain": "d", "dc_ip": "1"}, headers=AUTH).status_code == 404
    assert client.get("/api/v1/validation/jobs/nope").status_code == 401   # token required


def test_reveal_requires_valid_index_and_returns_value(client, tmp_path):
    from purplesploit.validation.credential_store import CredentialStore
    from purplesploit.validation.config import ValidationConfig
    from purplesploit.validation.executors.base import Credential, CAP_PASSWORD
    from purplesploit.validation import states
    # The store is PINNED to <data_dir>/cred-store (client fixture data_dir == tmp_path);
    # a caller cannot point reveal at an arbitrary path.
    cfg = ValidationConfig(domain="d.local", dc_ip="10.0.0.1", output_dir=tmp_path,
                           cred_store_dir=str(tmp_path / "cred-store"))
    CredentialStore.from_config(cfg).upsert([Credential(
        state=states.S0_USER_CREDS, channel=CAP_PASSWORD, value="Cracked-Pass-1",
        principal="svc_sql", domain="d.local", secret_type="password", source_technique="KERBEROAST")])
    # masked list never carries the value
    assert "Cracked-Pass-1" not in client.post(
        "/api/v1/validation/creds/list", json={}, headers=AUTH).text
    # explicit reveal returns it
    r = client.post("/api/v1/validation/creds/reveal", json={"index": 0}, headers=AUTH)
    assert r.status_code == 200 and r.json()["value"] == "Cracked-Pass-1"
    # out-of-range and a bool index are both rejected; unauth is 401
    assert client.post("/api/v1/validation/creds/reveal", json={"index": 9}, headers=AUTH).status_code == 422
    assert client.post("/api/v1/validation/creds/reveal", json={"index": True}, headers=AUTH).status_code == 422
    assert client.post("/api/v1/validation/creds/reveal", json={"index": 0}).status_code == 401
    # a caller-supplied store path is IGNORED (pinned) -> no traversal
    assert client.post("/api/v1/validation/creds/reveal",
                       json={"index": 0, "cred_store_dir": "/etc"}, headers=AUTH).json()["value"] == "Cracked-Pass-1"


# ---- S5: credential add, jobs list, autopwn/ADCS wiring -------------------------
def test_creds_add_then_list_masked_then_reveal(client):
    r = client.post("/api/v1/validation/creds/add",
                    json={"user": "svc_sql", "domain": "corp.local", "type": "password",
                          "secret": "Added-Over-Http-1"}, headers=AUTH)
    assert r.status_code == 201 and r.json()["added"] is True
    lst = client.post("/api/v1/validation/creds/list", json={}, headers=AUTH)
    assert "Added-Over-Http-1" not in lst.text                # stored masked
    assert any(c["principal"] == "svc_sql" for c in lst.json()["credentials"])
    rv = client.post("/api/v1/validation/creds/reveal", json={"index": 0}, headers=AUTH)
    assert rv.status_code == 200 and rv.json()["value"] == "Added-Over-Http-1"


def test_creds_add_rejects_bad_identity(client):
    assert client.post("/api/v1/validation/creds/add",
                       json={"user": "a@b", "domain": "corp.local", "secret": "x"},
                       headers=AUTH).status_code == 422
    assert client.post("/api/v1/validation/creds/add", json={}).status_code == 401


def test_jobs_list_is_empty_initially(client):
    assert client.get("/api/v1/validation/jobs", headers=AUTH).json() == {"jobs": []}


def test_autopwn_and_adcs_endpoints_wired_and_gated(client):
    # auth + input validation without running the engine (no DC in tests)
    assert client.post("/api/v1/validation/autopwn", json={}).status_code == 401
    assert client.post("/api/v1/validation/autopwn", json={"domain": "d"}, headers=AUTH).status_code == 422
    assert client.post("/api/v1/validation/adcs/inventory", json={}, headers=AUTH).status_code == 422
    assert client.post("/api/v1/validation/adcs/ca-info", json={"dc_ip": "1"}, headers=AUTH).status_code == 422


def test_config_builder_maps_whitelisted_fields(tmp_path):
    svc = va.ValidationService(str(tmp_path))
    cfg = svc._config({"domain": "d.local", "dc_ip": "10.0.0.1", "dns_server": "10.0.0.1",
                       "username": "op", "allow_destructive": True, "evil": "ignored"},
                      subdir="x")
    assert cfg.domain == "d.local" and cfg.dns_server == "10.0.0.1"
    assert cfg.username == "op" and cfg.allow_destructive is True
    assert not hasattr(cfg, "evil")                            # unknown field dropped
