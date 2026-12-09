"""Browser parity over real registry/broker handlers, with no external tools.

Direct handler tests also run in socket-restricted sandboxes. The HTTP smoke
test exercises request routing/serialization under Starlette outside that sandbox.
"""
import json
import time

import pytest
from fastapi import FastAPI, HTTPException, Response
from fastapi.testclient import TestClient

from purplesploit.core.framework import Framework
from purplesploit.core.module import BaseModule
from purplesploit.registry import CapabilityRegistry
from purplesploit.registry.adapters import ExecutorCapabilityAdapter, ModuleCapabilityAdapter
from purplesploit.registry.adapters.secrets_scan import SecretsScanProvider
from purplesploit.registry.schema import CanonicalParamSpec
from purplesploit.registry.spec import CapabilityProvider, CapabilitySpec, PreparedCapability, make_job_result
from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.application import PurpleSploitServices
from purplesploit.services.registry_api import RegistrySurface, create_registry_router
from purplesploit.services.validation_jobs import PublicError
from purplesploit.validation.executors import REGISTRY
from tests.unit.registry._helpers import (
    RequiresTargetCredModule, SentinelStdoutModule, SENTINEL_STDOUT,
    ScriptedLapsRunner, SENTINEL_LAPS,
)

SECRET = "S3-operator-secret-9e7a"


class _ObservedModule(BaseModule):
    @property
    def name(self):
        return "Observed host"

    @property
    def description(self):
        return "Emits one normalized host observation"

    @property
    def author(self):
        return "tests"

    @property
    def category(self):
        return "test"

    def _init_options(self):
        self.options = {}

    def run(self):
        return {"success": True, "hosts": [{"host": "10.23.45.67"}]}


class _ExtraProvider(CapabilityProvider):
    """Prove future/custom surfaces need no browser/server ID dispatch changes."""
    id = "custom/secrets-scan"

    def __init__(self, destructive=False):
        self.destructive = destructive
        self.calls = []

    def describe(self):
        return CapabilitySpec(self.id, "Secrets scan", "secrets", "custom", "background",
                              metadata={"destructive": self.destructive})

    def prepare(self, runtime, target_or_finding=None, credential_ref=None):
        def execute(inputs):
            self.calls.append(inputs)
            return make_job_result(self.id, "custom", "complete", public={"matches": 2},
                                   private={"recovered": SECRET})
        return PreparedCapability(self.describe(), [
            CanonicalParamSpec("api_key", "str", secret=True),
            CanonicalParamSpec("limit", "int", default=5),
        ], execute)


@pytest.fixture
def web(tmp_path):
    fw = Framework(db_path=str(tmp_path / "framework.db"),
                   plugins_dir=tmp_path / "plugins", plugin_config_dir=tmp_path / "plugin-state")
    registry = CapabilityRegistry()
    for path, cls in (("test/sentinel", SentinelStdoutModule), ("impacket/reqcred", RequiresTargetCredModule)):
        fw.register_module(path, cls)
        registry.register(ModuleCapabilityAdapter(path, cls))
    registry.register(ExecutorCapabilityAdapter("LAPS", REGISTRY["LAPS"]))
    broker = ExecutionBroker(registry)
    services = PurpleSploitServices(fw, tmp_path / "application")
    surface = RegistrySurface(broker, fw, tmp_path / "websvc", services=services)
    router = create_registry_router(surface)
    handlers = {route.path: route.endpoint for route in router.routes}
    yield surface, handlers, router
    # Bound secret products are owned by the broker, not by the HTTP layer.
    broker.release_all()


def wait_for(surface, jid, states):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        snapshot = surface.jobs.get(jid).snapshot()
        if snapshot["status"] in states:
            return snapshot
        time.sleep(.01)
    pytest.fail("registry job did not reach expected state")


def test_catalog_handler_lists_all_registered_capabilities_including_fleet(web):
    surface, handlers, _ = web
    catalog = handlers["/api/v1/registry/capabilities"](surface_kind=None)
    ids = {c["id"] for c in catalog["capabilities"]}
    assert ids == set(surface.broker.registry.ids())
    assert {"module/test/sentinel", "validation/LAPS", "aranum/fleet-privesc",
            "aranum/network-enum", "aranum/privesc-enum"} <= ids
    assert catalog["surfaces"] == {"aranum": 3, "module": 2, "technique": 1}
    assert all(c["surface_kind"] == "module" for c in
               handlers["/api/v1/registry/capabilities"](surface_kind="module")["capabilities"])


def test_prepare_handler_returns_bound_module_and_technique_params_no_secret(web):
    _, handlers, _ = web
    prepare = handlers["/api/v1/registry/prepare"]
    form = prepare(body={"id": "module/impacket/reqcred", "target": {"ip": "10.0.0.5"},
                         "credential": {"username": "alice", "password": SECRET}})
    params = {p["name"]: p for p in form["params"]}
    assert params["RHOST"]["default"] == "10.0.0.5"
    assert params["USERNAME"]["resolved"] is True
    assert params["PASSWORD"]["secret"] is True
    assert params["PASSWORD"]["default"] is None and params["PASSWORD"]["resolved"] is True
    assert SECRET not in json.dumps(form)
    technique = prepare(body={"id": "validation/LAPS", "target": "dc01",
                              "config": {"domain": "lab.local", "dc_ip": "10.0.0.1"}})
    assert technique["id"] == "validation/LAPS" and technique["params"]
    assert "cred_requirements" in technique and "required" in technique


def test_prepare_uses_illustrative_scope_but_run_still_requires_live_scope(web):
    _, handlers, _ = web
    form = handlers["/api/v1/registry/prepare"](body={"id": "validation/LAPS"})
    assert form["id"] == "validation/LAPS" and form["params"]

    with pytest.raises(HTTPException) as denied:
        handlers["/api/v1/registry/run"](
            response=Response(), body={"id": "validation/LAPS"})
    assert denied.value.status_code == 422
    assert "config.domain and config.dc_ip" in denied.value.detail


def test_registry_native_secrets_scan_prepares_and_runs_without_ad_scope(web):
    surface, handlers, _ = web
    surface.broker.registry.register(SecretsScanProvider())
    form = handlers["/api/v1/registry/prepare"](
        body={"id": "validation/SECRETS-SCAN"})
    assert {item["name"] for item in form["params"]} >= {"transport", "root"}

    scan_root = surface.data_dir / "scan-fixture"
    scan_root.mkdir(parents=True)
    (scan_root / "readme.txt").write_text("ordinary fixture content\n")
    result = handlers["/api/v1/registry/run"](response=Response(), body={
        "id": "validation/SECRETS-SCAN",
        "inputs": {"transport": "local_path", "root": str(scan_root), "max_files": 10},
        "confirm_destructive": True,
    })
    assert result["status"] == "complete"
    assert result["result"]["transport"] == "local_path"


def test_registry_validation_config_matches_dedicated_api_fields(web):
    surface, _, _ = web
    runtime, _ = surface._runtime_for("validation/SHARE-LOOT", {
        "domain": "lab.test", "dc_ip": "192.0.2.10",
        "share_protocol": "nfs", "share_access_mode": "crawl",
        "share_max_files": 42, "extra_targets": ["192.0.2.20"],
    })
    cfg = runtime.validation_config
    assert cfg.share_protocol == "nfs" and cfg.share_max_files == 42
    assert cfg.extra_targets == ["192.0.2.20"]
    with pytest.raises(PublicError):
        surface._runtime_for("validation/LAPS", {
            "domain": "lab.test", "dc_ip": "192.0.2.10", "share_protocol": "ftp",
        })


def test_run_handler_returns_only_public_jobresult(web):
    surface, handlers, _ = web
    engagement = surface.services.engagement_create(name="Registry result sink")
    response = Response()
    result = handlers["/api/v1/registry/run"](response=response, body={
        "id": "module/test/sentinel", "inputs": {}, "credential": {
            "username": "alice", "password": SECRET},
        "engagement_id": engagement["id"]})
    assert result["status"] == "success"
    assert set(result) == {"capability_id", "surface_kind", "status", "job_id", "result"}
    assert SECRET not in json.dumps(result) and SENTINEL_STDOUT not in json.dumps(result)
    assert surface.broker.private(result["job_id"]) is None
    assert surface.broker.tracked_ids() == []
    recorded = surface.services.engagement_get(engagement["id"])["executions"]
    assert len(recorded) == 1
    assert recorded[0]["request_id"] in {
        item["execution"]["request_id"]
        for item in surface.framework.session.module_history
    }


def test_registry_consumes_normalized_observations_before_private_release(web):
    surface, _, _ = web
    surface.framework.register_module("test/observed", _ObservedModule)
    surface.broker.registry.register(
        ModuleCapabilityAdapter("test/observed", _ObservedModule),
    )
    engagement = surface.services.engagement_create(name="Observation sink")

    public = surface.run({
        "id": "module/test/observed",
        "engagement_id": engagement["id"],
        "approval_id": "approval-observation-1",
        "target": "10.23.45.67",
        "credential": {"username": "alice", "password": SECRET},
    })

    execution = surface.services.engagement_get(engagement["id"])["executions"][0]
    observation = execution["observations"][0]
    assert observation["target"] == "10.23.45.67"
    assert observation["engagement_id"] == engagement["id"]
    assert observation["approval_id"] == "approval-observation-1"
    assert observation["authorized_targets"] == ["10.23.45.67"]
    assert observation["auth_context"]["account_ref"]
    assert surface.broker.private(public["job_id"]) is None
    assert surface.broker.tracked_ids() == []


def test_technique_background_progress_and_result_do_not_publish_recovered_secrets(web, monkeypatch):
    surface, _, _ = web
    runner = ScriptedLapsRunner()
    runtime_for = surface._runtime_for

    def scripted(cap_id, config):
        runtime, resolver = runtime_for(cap_id, config)
        runtime.command_runner = runner
        return runtime, resolver

    monkeypatch.setattr(surface, "_runtime_for", scripted)
    job = surface.run({"id": "validation/LAPS", "target": {"host": "dc01.lab.local"},
                       "config": {"domain": "lab.local", "dc_ip": "10.0.0.1"},
                       "credential": {"username": "alice", "password": SECRET}, "background": True})
    snapshot = wait_for(surface, job["id"], {"complete", "failed"})
    result = snapshot["result"]
    assert snapshot["status"] == "complete" and result["status"] == "complete"
    assert result["result"]["schema"] == "proof.v1" and runner.calls
    assert any(e["message"] == "command started" for e in snapshot["events"])
    assert SECRET not in json.dumps(snapshot) and SENTINEL_LAPS not in json.dumps(snapshot)
    assert surface.broker.private(result["job_id"]) is None
    assert surface.broker.tracked_ids() == []
    recovered = surface.framework.database.get_credentials()
    assert len(recovered) == 1
    assert recovered[0]["username"] == "administrator"
    assert recovered[0]["domain"] == "dc01.lab.local"
    assert recovered[0]["scope"] == "local"
    assert recovered[0]["local_host"] == "dc01.lab.local"
    assert recovered[0]["password"] == SENTINEL_LAPS


def test_registered_custom_surface_runs_and_streams_public_results(web):
    surface, handlers, _ = web
    provider = _ExtraProvider()
    surface.broker.registry.register(provider)
    response = Response()
    job = handlers["/api/v1/registry/run"](response=response, body={
        "id": provider.id, "inputs": {"api_key": SECRET}, "background": True})
    assert response.status_code == 202
    snapshot = wait_for(surface, job["id"], {"complete"})
    assert snapshot["result"]["result"] == {"matches": 2}
    assert provider.calls == [{"api_key": SECRET}]
    assert SECRET not in json.dumps(snapshot)
    assert surface.broker.private(snapshot["result"]["job_id"]) is None
    assert surface.broker.tracked_ids() == []
    stream = handlers["/api/v1/registry/jobs/{job_id}/stream"](job_id=job["id"], last_event_id=None)

    async def collect():
        return "".join([frame async for frame in stream.body_iterator])

    # Terminal replay has no await/sleep: drive it directly, without allocating
    # an event-loop self-pipe (sockets are prohibited in the coding sandbox).
    coroutine = collect()
    with pytest.raises(StopIteration) as done:
        coroutine.send(None)
    text = done.value.value
    assert "event: status" in text and "event: end" in text and SECRET not in text
    assert stream.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("approve", [True, False, "true"])
def test_background_gate_approve_deny_is_strict_and_broker_still_enforces(web, approve):
    surface, handlers, _ = web
    provider = _ExtraProvider(destructive=True)
    surface.broker.registry.register(provider)
    job = surface.run({"id": provider.id, "background": True, "confirm_destructive": True})
    snapshot = wait_for(surface, job["id"], {"awaiting_approval"})
    assert snapshot["pending_gate"]["detail"] == {"capability_id": provider.id}
    assert not provider.calls
    answer = handlers["/api/v1/registry/jobs/{job_id}/approve"](job_id=job["id"], body={"approve": approve})
    assert answer["approved"] is (approve is True)
    result = wait_for(surface, job["id"], {"complete"})["result"]
    if approve is True:
        assert result["status"] == "complete" and provider.calls
    else:
        assert result["result"]["reason"] == "destructive_unconfirmed" and not provider.calls


def test_background_cancel_denies_pending_gate_without_execution(web):
    surface, handlers, _ = web
    provider = _ExtraProvider(destructive=True)
    surface.broker.registry.register(provider)
    job = surface.run({"id": provider.id, "confirm_destructive": True})  # automatic background mode
    wait_for(surface, job["id"], {"awaiting_approval"})
    handlers["/api/v1/registry/jobs/{job_id}/cancel"](job_id=job["id"])
    snapshot = wait_for(surface, job["id"], {"cancelled"})
    assert not provider.calls and snapshot["result"]["result"]["reason"] == "job_cancelled"
    with pytest.raises(HTTPException) as conflict:
        handlers["/api/v1/registry/jobs/{job_id}/approve"](job_id=job["id"], body={"approve": True})
    assert conflict.value.status_code == 409


@pytest.mark.parametrize("body", [
    {"id": "validation/LAPS", "config": []},
    {"id": "validation/LAPS", "config": {"domain": [], "dc_ip": "10.0.0.1"}},
    {"id": "module/test/sentinel", "inputs": []},
    {"id": "module/test/sentinel", "approval_id": {}},
    {"id": "module/test/sentinel", "background": "true"},
    {"id": "module/test/sentinel", "credential": {"index": SECRET}},
])
def test_invalid_requests_are_fixed_secret_free_errors(web, body):
    _, handlers, _ = web
    with pytest.raises(HTTPException) as error:
        handlers["/api/v1/registry/run"](response=Response(), body=body)
    assert error.value.status_code == 422 and SECRET not in error.value.detail


def test_portal_assets_and_traversal_are_confined_to_static_root(web):
    _, handlers, _ = web
    assert handlers["/"]().path.name == "index.html"
    asset = handlers["/static/{asset_path:path}"]
    assert asset(asset_path="validation.html").path.name == "validation.html"
    assert asset(asset_path="js/validation.js").path.name == "validation.js"
    with pytest.raises(HTTPException) as denied:
        asset(asset_path="../../services/registry_api.py")
    assert denied.value.status_code == 404


def test_registry_http_catalog_prepare_and_public_run(web):
    _, _, router = web
    app = FastAPI()
    app.include_router(router)
    with TestClient(app) as client:
        assert "validation/LAPS" in {c["id"] for c in client.get(
            "/api/v1/registry/capabilities").json()["capabilities"]}
        form = client.post("/api/v1/registry/prepare", json={"id": "module/impacket/reqcred"})
        assert form.status_code == 200 and form.json()["params"]
        result = client.post("/api/v1/registry/run", json={"id": "module/test/sentinel"})
        assert result.status_code == 200 and result.json()["status"] == "success"
        assert SENTINEL_STDOUT not in result.text and "private" not in result.text


def test_inventory_selectors_bind_modules_and_validation_from_one_store(web):
    surface, handlers, _ = web
    surface.framework.database.add_target(
        "network", "192.0.2.10", "dc01",
        {"role": "domain_controller", "domain": "lab.test", "dc_ip": "192.0.2.10"},
    )
    surface.framework.add_credential(
        "alice", password=SECRET, domain="lab.test", dcip="192.0.2.10",
        dns="192.0.2.11", name="domain admin", scope="domain",
    )
    account_ref = surface.framework.database.get_credentials()[0]["account_ref"]

    module = handlers["/api/v1/registry/prepare"](body={
        "id": "module/impacket/reqcred", "target": "dc01", "credential": account_ref,
    })
    module_params = {item["name"]: item for item in module["params"]}
    assert module_params["RHOST"]["default"] == "192.0.2.10"
    assert module_params["USERNAME"]["resolved"] is True
    assert module_params["PASSWORD"]["resolved"] is True
    assert SECRET not in json.dumps(module)

    captured = {}
    original = surface._runtime_for_form

    def inspect(cap_id, config):
        captured.update(config)
        return original(cap_id, config)

    surface._runtime_for_form = inspect
    validation = handlers["/api/v1/registry/prepare"](body={
        "id": "validation/LAPS", "target": "dc01", "credential": account_ref,
    })
    assert validation["id"] == "validation/LAPS"
    assert captured["domain"] == "lab.test"
    assert captured["dc_ip"] == "192.0.2.10"


def test_selected_target_scope_wins_over_stale_credential_routing_hints(web):
    surface, handlers, _ = web
    surface.framework.database.add_target(
        "network", "192.0.2.10", "dc01",
        {"role": "domain_controller", "domain": "target.test", "dc_ip": "192.0.2.10"},
    )
    surface.framework.add_credential(
        "alice", password=SECRET, domain="credential.test", dcip="127.0.0.1",
        name="stale route", scope="domain",
    )
    account_ref = surface.framework.database.get_credentials()[0]["account_ref"]
    captured = {}
    original = surface._runtime_for_form

    def inspect(cap_id, config):
        runtime, resolver = original(cap_id, config)
        captured["before"] = runtime.validation_config
        return runtime, resolver

    surface._runtime_for_form = inspect
    form = handlers["/api/v1/registry/prepare"](body={
        "id": "validation/LAPS", "target": "dc01", "credential": account_ref,
    })
    assert form["id"] == "validation/LAPS"
    assert captured["before"].domain == "target.test"
    assert captured["before"].dc_ip == "192.0.2.10"


def test_context_and_workspace_are_persistent_public_only_state(web):
    surface, handlers, _ = web
    surface.framework.add_credential(
        "alice", password=SECRET, domain="lab.test", name="alice", scope="domain",
    )
    account_ref = surface.framework.database.get_credentials()[0]["account_ref"]
    assert surface.context() == {"target": "", "credential": ""}
    assert surface.save_context({"target": "192.0.2.10", "credential": account_ref}) == {
        "target": "192.0.2.10", "credential": account_ref,
    }

    saved = surface.save_workspace({
        "id": "module/impacket/reqcred",
        "draft": {
            "target": "192.0.2.10", "credential": account_ref,
            "config": {
                "domain": "lab.test", "password": SECRET,
                "nt_hash": SECRET, "aes_key": SECRET,
            },
            "inputs": {"USERNAME": "alice", "PASSWORD": SECRET},
            "background": False,
        },
    })
    assert saved["draft"]["config"] == {"domain": "lab.test"}
    assert saved["draft"]["inputs"] == {"USERNAME": "alice"}
    assert SECRET not in json.dumps(saved)
    assert surface.workspace()["selected"] == "module/impacket/reqcred"


def test_workspace_read_purges_legacy_secret_state_at_rest(web):
    surface, _, _ = web
    cap_id = "module/impacket/reqcred"
    key = surface._workspace_key(cap_id)
    surface.framework.database.set_operator_state(key, {
        "draft": {
            "target": "192.0.2.10", "credential": "",
            "config": {"domain": "lab.test", "aes_key": SECRET},
            "inputs": {"USERNAME": "alice", "PASSWORD": SECRET},
            "background": False,
        },
        "last_result": {"status": "complete", "COOKIES": SECRET, "AESKEY": SECRET},
    })

    loaded = surface.workspace(cap_id)
    persisted = surface.framework.database.get_operator_state(key, {})

    assert loaded["draft"]["config"] == {"domain": "lab.test"}
    assert loaded["draft"]["inputs"] == {"USERNAME": "alice"}
    assert loaded["last_result"]["COOKIES"] == "[redacted]"
    assert loaded["last_result"]["AESKEY"] == "[redacted]"
    assert SECRET not in json.dumps(loaded)
    assert SECRET not in json.dumps(persisted)
