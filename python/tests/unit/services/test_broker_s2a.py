"""S2a: execution broker + shared credential resolver + composition root.

Proves the broker drives a MODULE capability and a VALIDATION technique end-to-end
returning only the PUBLIC JobResult; that the gate-denial and destructive-deny paths
produce safe, secret-free, incomplete results without executing; that the shared
resolver produces the credential_ref BOTH worlds consume (supplied + store); and
that no sentinel secret reaches the broker's public output or the registry HTTP
surface. The composition root (`build_application`) mounts the validation + registry
surfaces under one ApplicationSecurity and stays fail-closed.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from purplesploit.registry import CapabilityRegistry
from purplesploit.registry.adapters import (ExecutorCapabilityAdapter,
                                             ModuleCapabilityAdapter)
from purplesploit.registry.spec import Runtime
from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors import REGISTRY as EXECUTORS
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, Credential, ValidationExecutor,
    CAP_PASSWORD, CAP_NT_HASH)

from purplesploit.services.broker import ExecutionBroker
from purplesploit.services.credentials import (CredentialResolver,
                                               CredentialResolutionError,
                                               ResolvedCredential)
from purplesploit.services.registry_api import RegistrySurface

from tests.unit.registry._helpers import (
    make_framework, make_runtime, make_validation_config, ScriptedLapsRunner,
    SliceEnumModule, SentinelStdoutModule, RequiresTargetCredModule,
    SENTINEL_STDOUT, SENTINEL_LAPS, OPERATOR_PASSWORD)


# A destructive/mutating technique whose STATIC posture must trip the broker gate.
class _DestructiveTech(ValidationExecutor):
    technique = "DESTRUCTIVE-TEST"
    technique_class = "test"
    terminal_kind = "authn_success"
    mutating = True
    destructive = True

    def param_specs(self, ctx, finding):
        return []

    def execute(self, ctx, finding, params):
        return {"steps": [], "gate": {"classifier": "not_required", "op": None},
                "mutation": {"applied": True}, "terminal_fact": {"ok": True},
                "complete": True, "errors": []}


# ------------------------------------------------------------------ broker: both worlds
def test_broker_runs_module_capability_returns_public_only(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule,
                                         operation="scan"))
    broker = ExecutionBroker(reg)
    result = broker.run("module/test/slice_enum#scan", Runtime(framework=fw),
                        inputs={"RHOST": "10.9.9.9"})
    assert result.status == "success"
    public = result.to_dict()
    assert public["result"]["capability_id"] == "module/test/slice_enum#scan"
    assert public["surface_kind"] == "module"
    # the raw result (with the echoed host) is private, reachable only via the broker
    assert broker.private(result.job_id)["data"]["host"] == "10.9.9.9"


def test_broker_runs_validation_technique_end_to_end(tmp_path):
    fw = make_framework(tmp_path)
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    runner = ScriptedLapsRunner()
    rt = make_runtime(framework=fw, validation_config=make_validation_config(tmp_path),
                      command_runner=runner)
    result = broker.run("validation/LAPS", rt,
                        target_or_finding={"host": "dc01.lab.local"})
    assert result.status == "complete"
    assert result.surface_kind == "technique"
    assert result.to_dict()["result"]["schema"] == "proof.v1"
    assert runner.calls, "the technique actually executed"


# ------------------------------------------------------------------ gates
def test_authorizer_denied_is_safe_incomplete_and_does_not_execute(tmp_path):
    fw = make_framework(tmp_path)
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    runner = ScriptedLapsRunner()
    rt = Runtime(framework=fw, validation_config=make_validation_config(tmp_path),
                 command_runner=runner, authorizer=AuthorizedLabProvider(False),
                 output_dir=tmp_path / "val-run")
    result = broker.run("validation/LAPS", rt,
                        target_or_finding={"host": "dc01.lab.local"})
    assert result.status == "incomplete"
    body = result.to_dict()["result"]
    assert body["allowed"] is False and body["reason"] == "authorizer_denied"
    assert not runner.calls, "a denied run must NOT execute"
    assert result.private is None            # nothing stashed out-of-band


def test_destructive_gate_denies_unless_confirmed(tmp_path):
    fw = make_framework(tmp_path)
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("DESTRUCTIVE-TEST", _DestructiveTech))
    broker = ExecutionBroker(reg)
    rt = make_runtime(framework=fw, validation_config=make_validation_config(tmp_path))

    denied = broker.run("validation/DESTRUCTIVE-TEST", rt,
                        target_or_finding={"host": "dc01.lab.local"},
                        confirm_destructive=False)
    assert denied.status == "incomplete"
    assert denied.to_dict()["result"]["reason"] == "destructive_unconfirmed"

    confirmed = broker.run("validation/DESTRUCTIVE-TEST", rt,
                           target_or_finding={"host": "dc01.lab.local"},
                           confirm_destructive=True)
    assert confirmed.status == "complete"


def test_engagement_policy_denies_out_of_scope(tmp_path):
    from purplesploit.core.policy import PolicyEngine
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule,
                                         operation="scan"))
    policy = PolicyEngine()
    policy.register({
        "engagement_id": "e1", "authorized_by": "op",
        "authorization_reference": "ref-1",
        "starts_at": "2000-01-01T00:00:00+00:00",
        "ends_at": "2999-01-01T00:00:00+00:00",
        "scope": {"include": ["10.0.0.0/24"]},
        "allowed_risks": ["passive", "low", "medium", "high", "critical"],
    })
    broker = ExecutionBroker(reg, policy=policy)
    # in-scope target runs
    ok = broker.run("module/test/slice_enum#scan", Runtime(framework=fw),
                    inputs={"RHOST": "10.0.0.5"}, engagement_id="e1",
                    target_or_finding={"ip": "10.0.0.5"})
    assert ok.status == "success"
    # out-of-scope target is a safe, coded denial
    denied = broker.run("module/test/slice_enum#scan", Runtime(framework=fw),
                        inputs={"RHOST": "192.168.1.9"}, engagement_id="e1",
                        target_or_finding={"ip": "192.168.1.9"})
    assert denied.status == "incomplete"
    body = denied.to_dict()["result"]
    assert body["reason"] == "policy_denied" and body["code"] == "out_of_scope"


# ------------------------------------------------------------------ credential resolver
def test_resolver_supplied_produces_both_world_keys():
    r = CredentialResolver()
    pw = r.resolve({"username": "joe", "domain": "lab.local", "password": "PwSecret!1"})
    assert pw.credential_ref["username"] == "joe"
    assert pw.credential_ref["domain"] == "lab.local"
    assert pw.credential_ref["password"] == "PwSecret!1"
    assert pw.secret_type == "password" and pw.source == "supplied"
    assert pw.handle.channel == CAP_PASSWORD and pw.handle.value == "PwSecret!1"
    # to_public carries NO secret value
    assert "PwSecret!1" not in json.dumps(pw.to_public())
    assert pw.to_public()["has_secret"] is True

    nh = r.resolve({"user": "svc$", "domain": "lab.local", "nt_hash": "a" * 32})
    assert nh.credential_ref["hash"] == "a" * 32          # module spelling
    assert nh.credential_ref["nt_hash"] == "a" * 32       # validation spelling
    assert nh.handle.channel == CAP_NT_HASH and nh.handle.is_machine is True

    assert r.resolve(None) is None
    assert isinstance(r.resolve(ResolvedCredential()), ResolvedCredential)
    with pytest.raises(CredentialResolutionError):
        r.resolve({"index": -1})


def test_resolver_store_reference(tmp_path):
    cfg = ValidationConfig(domain="lab.local", dc_ip="10.0.0.1",
                           output_dir=tmp_path / "run",
                           cred_store_dir=str(tmp_path / "cred-store"))
    CredentialStore.from_config(cfg).upsert([Credential(
        state=states.S0_USER_CREDS, channel=CAP_PASSWORD, value="StorePw!1",
        principal="alice", domain="lab.local", secret_type="password",
        source_technique="OPERATOR")])
    res = CredentialResolver.from_config(cfg).resolve({"index": 0})
    assert res.source == "store" and res.principal == "alice"
    assert res.credential_ref["username"] == "alice"
    assert res.credential_ref["password"] == "StorePw!1"
    # a store resolver is needed for a store ref
    with pytest.raises(CredentialResolutionError):
        CredentialResolver().resolve({"index": 0})


def test_resolved_ref_is_consumed_by_the_module_world(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("impacket/reqcred", RequiresTargetCredModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("impacket/reqcred", RequiresTargetCredModule))
    broker = ExecutionBroker(reg)
    res = CredentialResolver().resolve(
        {"username": "administrator", "domain": "lab.local", "password": OPERATOR_PASSWORD})
    # required RHOST+USERNAME satisfied by target + resolved credential (submit({}))
    result = broker.run("module/impacket/reqcred", Runtime(framework=fw),
                        target_or_finding={"ip": "10.0.0.5"},
                        credential_ref=res.credential_ref, inputs={})
    assert result.status == "success"
    private = broker.private(result.job_id)
    assert private["data"]["user"] == "administrator"
    assert private["data"]["rhost"] == "10.0.0.5"


def test_resolved_ref_is_accepted_by_the_validation_world(tmp_path):
    fw = make_framework(tmp_path)
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    # a base config with NO creds; the resolved ref supplies them to the technique
    cfg = make_validation_config(tmp_path, username="", password=None)
    rt = make_runtime(framework=fw, validation_config=cfg,
                      command_runner=ScriptedLapsRunner())
    res = CredentialResolver().resolve(
        {"username": "administrator", "domain": "lab.local", "password": OPERATOR_PASSWORD})
    result = broker.run("validation/LAPS", rt, target_or_finding={"host": "dc01.lab.local"},
                        credential_ref=res.credential_ref)
    assert result.status in {"complete", "incomplete"}       # accepted, ran
    assert OPERATOR_PASSWORD not in json.dumps(result.to_dict())


# ------------------------------------------------------------------ sentinel absence
def test_sentinel_absent_from_module_public_output(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/sentinel", SentinelStdoutModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/sentinel", SentinelStdoutModule))
    broker = ExecutionBroker(reg)
    result = broker.run("module/test/sentinel", Runtime(framework=fw))
    assert SENTINEL_STDOUT not in json.dumps(result.to_dict())
    # but it IS in the private products the broker holds out-of-band
    assert SENTINEL_STDOUT in json.dumps(broker.private(result.job_id), default=str)
    broker.release(result.job_id)
    assert broker.private(result.job_id) is None


def test_sentinel_credential_absent_from_validation_public_output(tmp_path):
    fw = make_framework(tmp_path)
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    rt = make_runtime(framework=fw, validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner())
    result = broker.run("validation/LAPS", rt, target_or_finding={"host": "dc01.lab.local"})
    blob = json.dumps(result.to_dict())
    assert OPERATOR_PASSWORD not in blob         # operator credential never public
    assert SENTINEL_LAPS not in blob             # the recovered LAPS secret never public


# ------------------------------------------------------------------ registry HTTP surface
def test_registry_surface_run_keeps_secret_off_the_http_path(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/sentinel", SentinelStdoutModule)
    fw.register_module("impacket/reqcred", RequiresTargetCredModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/sentinel", SentinelStdoutModule))
    reg.register(ModuleCapabilityAdapter("impacket/reqcred", RequiresTargetCredModule))
    surface = RegistrySurface(ExecutionBroker(reg), fw, tmp_path / "websvc")

    out = surface.run({"id": "module/test/sentinel", "inputs": {}})
    assert out["status"] == "success"
    assert SENTINEL_STDOUT not in json.dumps(out)

    sentinel_pw = "S3NTINEL-CRED-PW-9931"
    out2 = surface.run({"id": "module/impacket/reqcred",
                        "target": {"ip": "10.0.0.5"},
                        "credential": {"username": "admin", "domain": "lab.local",
                                       "password": sentinel_pw},
                        "inputs": {}})
    assert out2["status"] == "success"
    assert sentinel_pw not in json.dumps(out2)


def test_registry_surface_catalog_and_errors(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule))
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    surface = RegistrySurface(ExecutionBroker(reg), fw, tmp_path / "websvc")
    catalog = surface.catalog()
    ids = {c["id"] for c in catalog["capabilities"]}
    assert "module/test/slice_enum" in ids and "validation/LAPS" in ids
    assert catalog["surfaces"]["technique"] >= 1
    # a validation run without config.domain/dc_ip is a fixed public error
    from purplesploit.services.validation_jobs import PublicError
    with pytest.raises(PublicError):
        surface.run({"id": "validation/LAPS", "target": {"host": "dc01"}})
    # an unknown id is a coded (non-raising) broker envelope
    unknown = surface.run({"id": "module/does/not/exist", "inputs": {}})
    assert unknown["result"]["error_code"] == "capability_not_found"


# ------------------------------------------------------------------ composition root
@pytest.fixture
def composed_client(tmp_path):
    from purplesploit.services.server import build_application
    app = build_application(api_token="production-fixture-token", data_dir=tmp_path,
                            agent_records={})
    with TestClient(app) as client:
        yield client


def test_build_application_mounts_validation_and_registry_under_one_security(composed_client):
    h = {"Authorization": "Bearer production-fixture-token"}
    # unchanged module-framework API still works + is fail-closed
    assert composed_client.get("/api/v1/modules").status_code == 401
    assert composed_client.get("/api/v1/modules", headers=h).status_code == 200
    # validation surface mounted under the SAME security
    assert composed_client.get("/api/v1/validation/techniques").status_code == 401
    assert composed_client.get("/api/v1/validation/techniques", headers=h).status_code == 200
    # registry-driven surface mounted + driven by the broker
    cat = composed_client.get("/api/v1/registry/capabilities", headers=h)
    assert cat.status_code == 200
    body = cat.json()
    assert "technique" in body["surfaces"] and "module" in body["surfaces"]
    assert any(c["id"] == "validation/LAPS" for c in body["capabilities"])


def test_build_application_registry_run_is_coded_and_fail_closed(composed_client):
    h = {"Authorization": "Bearer production-fixture-token"}
    # token-gated
    assert composed_client.post("/api/v1/registry/run", json={"id": "validation/LAPS"}).status_code == 401
    # missing validation config -> fixed 422, nothing leaks
    r = composed_client.post("/api/v1/registry/run", headers=h,
                             json={"id": "validation/LAPS", "target": {"host": "dc01"}})
    assert r.status_code == 422
    # unknown capability -> coded public envelope (200, broker-owned)
    r2 = composed_client.post("/api/v1/registry/run", headers=h,
                              json={"id": "module/nope/nope", "inputs": {}})
    assert r2.status_code == 200
    assert r2.json()["result"]["error_code"] == "capability_not_found"
