"""S2a: execution broker + shared credential resolver + composition root.

Proves the broker drives a MODULE capability and a VALIDATION technique end-to-end
returning only a PUBLIC result; that the gate-denial / destructive-deny / policy /
authorizer paths produce safe, secret-free, incomplete results without executing;
that the shared resolver produces the credential_ref BOTH worlds consume (supplied +
store); and that no sentinel secret reaches the broker's public output or the
registry HTTP surface. Includes a proving test per finding of the independent
security review (BLOCKER-1/2, HIGH-1..5). The composition root (`build_application`)
mounts the validation + registry surfaces under one ApplicationSecurity and stays
fail-closed.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
from threading import Event, Lock
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from purplesploit.core.execution import AuthContext, ExecutionOutcome, ExecutionRequest
from purplesploit.core.module import BaseModule, ExternalToolModule
from purplesploit.core.policy import PolicyEngine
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
    CAP_CCACHE, CAP_PASSWORD, CAP_NT_HASH, RunResult)
from purplesploit.validation.recommend import ParamSpec

from purplesploit.services.broker import ExecutionBroker, PublicJobResult
from purplesploit.services.credentials import (CredentialResolver,
                                               CredentialResolutionError,
                                               ResolvedCredential,
                                               activate_credential)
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


class _NoParamTech(ValidationExecutor):
    """A read-only technique with no params (isolates config/credential targets)."""
    technique = "NOPARAM-TEST"
    technique_class = "test"
    terminal_kind = "authn_success"
    mutating = False

    def param_specs(self, ctx, finding):
        return []

    def execute(self, ctx, finding, params):
        return {"steps": [], "gate": {"classifier": "not_required", "op": None},
                "mutation": {"applied": False}, "terminal_fact": {"ok": True},
                "complete": True, "errors": []}


class _HostsParamTech(ValidationExecutor):
    """A technique exposing a free-form ``hosts`` destination param (as SHARE-LOOT /
    SIGNING-RELAY do) that the broker must fail closed on under enforced policy."""
    technique = "HOSTS-PARAM-TEST"
    technique_class = "test"
    terminal_kind = "authn_success"
    mutating = False

    def param_specs(self, ctx, finding):
        return [ParamSpec(name="hosts", kind="free", description="free-form hosts",
                          recommended="", rationale="", required=False)]

    def execute(self, ctx, finding, params):
        return {"steps": [], "gate": {"classifier": "not_required", "op": None},
                "mutation": {"applied": False}, "terminal_fact": {"ok": True},
                "complete": True, "errors": []}


class _ProxyModule(BaseModule):
    """A module with a ``PROXY`` destination option the broker cannot classify."""

    @property
    def name(self) -> str:
        return "Proxy Module"

    @property
    def description(self) -> str:
        return "RHOST + an unclassifiable PROXY destination"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {
            "RHOST": {"value": None, "required": True, "description": "host",
                      "default": None, "type": "ip"},
            "PROXY": {"value": None, "required": False, "description": "proxy URL",
                      "default": None, "type": "string"},
        }

    def run(self):
        return {"success": True, "data": {}}


class _ScopeModule(BaseModule):
    """RHOST-only module (no port/free-form option) for engagement-scope tests, so
    the broker's fail-closed unclassified-target guard does not trip on it."""

    @property
    def name(self) -> str:
        return "Scope Module"

    @property
    def description(self) -> str:
        return "RHOST-only module for scope tests"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {"RHOST": {"value": None, "required": True,
                                  "description": "host", "default": None, "type": "ip"}}

    def run(self):
        return {"success": True, "data": {"rhost": self.get_option("RHOST")}}


class _RunnerProvenanceModule(ExternalToolModule):
    """External-tool fixture proving the broker's runner/provenance handoff."""

    @property
    def name(self):
        return "Runner Provenance Module"

    @property
    def description(self):
        return "Executes only through the injected runner"

    @property
    def author(self):
        return "tests"

    @property
    def category(self):
        return "test"

    def __init__(self, framework):
        super().__init__(framework)
        self.tool_name = "never-real-tool"

    def _init_options(self):
        self.options = {
            "RHOST": {"value": None, "required": True,
                      "description": "host", "default": None, "type": "ip"},
        }

    def get_operations(self):
        return [{"id": "probe", "name": "Probe", "handler": "run",
                 "requires": ["RHOST"]}]

    def build_command(self):
        return ["never-real-tool", self.get_option("RHOST")]

    def run(self):
        result = self.execute_command(self.build_command())
        result["observations"] = [{
            "kind": "host", "target": self.get_option("RHOST"),
        }]
        return result


class _BackgroundRunnerModule(_RunnerProvenanceModule):
    def get_operations(self):
        return [{"id": "launch", "name": "Launch", "handler": "run",
                 "requires": ["RHOST"], "background": True}]


class _FakeBackgroundHandle:
    def __init__(self, pid):
        self.pid = pid
        self.returncode = None
        self.terminated = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15


class _BackgroundRunner:
    default_timeout = 17

    def __init__(self):
        self.calls = []
        self.handles = []
        self._lock = Lock()

    def run(self, argv, **kwargs):
        raise AssertionError("background module used foreground runner path")

    def start(self, argv, **kwargs):
        with self._lock:
            handle = _FakeBackgroundHandle(4100 + len(self.handles))
            self.handles.append(handle)
            self.calls.append({
                "argv": list(argv),
                "env": kwargs.get("env"),
                "cwd": kwargs.get("cwd"),
                "stdin": kwargs.get("stdin"),
                "stdout_name": getattr(kwargs.get("stdout"), "name", None),
                "stderr_name": getattr(kwargs.get("stderr"), "name", None),
                "stdout_closed": lambda stream=kwargs.get("stdout"): stream.closed,
                "stderr_closed": lambda stream=kwargs.get("stderr"): stream.closed,
            })
        return handle


class _FreeformHostsModule(BaseModule):
    """A free-form ``HOSTS`` target option the broker cannot classify into TARGET_KEYS
    (the SHARE-LOOT hazard). Under enforced policy it must fail closed."""

    @property
    def name(self) -> str:
        return "Freeform Hosts Module"

    @property
    def description(self) -> str:
        return "Free-form hosts list the broker cannot classify"

    @property
    def author(self) -> str:
        return "tests"

    @property
    def category(self) -> str:
        return "test"

    def _init_options(self):
        self.options = {"HOSTS": {"value": None, "required": False,
                                  "description": "free-form host list",
                                  "default": None, "type": "string"}}

    def run(self):
        return {"success": True, "data": {}}


def _tech_runtime(tmp_path, *, runner=None, authorized=True, **cfg):
    """A technique runtime WITH an explicit authorizer (HIGH-1 requires one)."""
    rt = make_runtime(validation_config=make_validation_config(tmp_path, **cfg),
                      command_runner=runner or ScriptedLapsRunner())
    rt.authorizer = AuthorizedLabProvider(authorized)
    return rt


def _engagement(policy, include, *, risks=("passive", "low"), max_concurrency=4,
                engagement_id="e1"):
    policy.register({
        "engagement_id": engagement_id, "authorized_by": "op",
        "authorization_reference": "ref-1",
        "starts_at": "2000-01-01T00:00:00+00:00",
        "ends_at": "2999-01-01T00:00:00+00:00",
        "scope": {"include": list(include)},
        "allowed_risks": list(risks), "max_concurrency": max_concurrency,
    })
    return policy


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
    assert isinstance(result, PublicJobResult) and result.status == "success"
    public = result.to_dict()
    assert public["result"]["capability_id"] == "module/test/slice_enum#scan"
    assert public["surface_kind"] == "module"
    assert broker.private(result.job_id)["data"]["host"] == "10.9.9.9"


def test_broker_module_uses_injected_runner_and_persists_authorized_provenance(
        tmp_path, monkeypatch):
    class Runner:
        default_timeout = 17

        def __init__(self):
            self.calls = []

        def run(self, argv, **kwargs):
            self.calls.append((list(argv), dict(kwargs)))
            return RunResult(returncode=0, stdout="fixture-ok", stderr="")

    def forbidden(*_args, **_kwargs):
        pytest.fail("registry module bypassed injected command runner")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    fw = make_framework(tmp_path)
    fw.register_module("test/runner_provenance", _RunnerProvenanceModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter(
        "test/runner_provenance", _RunnerProvenanceModule, operation="probe",
    ))
    policy = _engagement(
        PolicyEngine(), ["192.0.2.10", "lab.test"], max_concurrency=2,
    )
    broker = ExecutionBroker(reg, policy=policy)
    runner = Runner()
    runtime = Runtime(
        framework=fw, command_runner=runner, output_dir=tmp_path / "runs",
    )
    credential_ref = {
        "account_ref": "account-fixture-1", "username": "alice",
        "domain": "lab.test", "auth_scope": "domain",
        "password": "private-password",
    }

    result = broker.run(
        "module/test/runner_provenance#probe", runtime,
        target_or_finding={"type": "network", "ip": "192.0.2.10"},
        credential_ref=credential_ref,
        inputs={"RHOST": "192.0.2.10"},
        engagement_id="e1", approval_id="approval-fixture-1",
    )

    assert result.status == "success"
    assert runner.calls == [
        (["never-real-tool", "192.0.2.10"], {
            "env": None, "timeout": 17, "cwd": str(tmp_path / "runs"),
            "input_data": None, "stdin": subprocess.DEVNULL,
        }),
    ]
    assert runtime.execution_request is None
    assert getattr(fw, "command_runner", None) is None

    private = broker.private(result.job_id)
    execution = private["execution"]
    assert execution["operation_name"] == "probe"
    assert execution["engagement_id"] == "e1"
    assert execution["approval_id"] == "approval-fixture-1"
    assert execution["targets"] == ["192.0.2.10", "lab.test"]
    assert execution["resolved_targets"] == execution["targets"]
    assert execution["auth_context"] == {
        "account_ref": "account-fixture-1", "scope": "domain",
        "domain": "lab.test", "local_host": None, "auth_method": "password",
    }
    observation = execution["observations"][0]
    assert observation["target"] == "192.0.2.10"
    assert observation["operation_name"] == "probe"
    assert observation["engagement_id"] == "e1"
    assert observation["approval_id"] == "approval-fixture-1"
    assert observation["authorized_targets"] == execution["targets"]
    assert observation["auth_context"] == execution["auth_context"]

    db_execution = json.loads(fw.database.get_module_history()[0]["results"])["execution"]
    global_execution = fw.session.module_history[-1]["execution"]
    assert db_execution == global_execution == execution
    assert "private-password" not in json.dumps(db_execution)


def test_background_external_module_uses_runner_handle_and_supports_cancel(
        tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("background module bypassed injected command runner")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    fw = make_framework(tmp_path)
    fw.command_runner = _BackgroundRunner()
    fw.register_module("test/background_runner", _BackgroundRunnerModule)
    request = ExecutionRequest(
        module_path="test/background_runner", operation_name="launch",
        options={"RHOST": "192.0.2.20"}, background=True,
        run_dir=str(tmp_path / "background-run"), env={"MODE": "fixture"},
        engagement_id="engagement-background", approval_id="approval-background",
        targets=["192.0.2.20"], resolved_targets=["192.0.2.20"],
        auth_context=AuthContext(
            account_ref="account-background", scope="domain",
            domain="lab.test", auth_method="password",
        ),
    )

    result = fw.execute_request(request)

    assert result.outcome is ExecutionOutcome.RUNNING
    assert result.success is False and result.finished_at is None
    assert result.pid == 4100 and result.handle is not None
    assert result.engagement_id == "engagement-background"
    assert result.approval_id == "approval-background"
    assert result.targets == result.resolved_targets == ["192.0.2.20"]
    assert result.auth_context.account_ref == "account-background"
    call = fw.command_runner.calls[0]
    assert call["argv"] == ["never-real-tool", "192.0.2.20"]
    assert call["env"] == {"MODE": "fixture"}
    assert call["cwd"] == str(tmp_path / "background-run")
    assert call["stdin"] is subprocess.DEVNULL
    assert call["stdout_name"].endswith(".stdout")
    assert call["stderr_name"].endswith(".stderr")
    assert call["stdout_closed"]() and call["stderr_closed"]()

    cancelled = result.handle.cancel()
    assert cancelled is result
    assert cancelled.outcome is ExecutionOutcome.CANCELLED
    assert cancelled.cancelled is True and cancelled.exit_code == -15
    assert cancelled.finished_at is not None
    assert fw.command_runner.handles[0].terminated is True


def test_background_external_module_handle_wait_completes_result(tmp_path, monkeypatch):
    monkeypatch.setattr(
        subprocess, "Popen",
        lambda *_args, **_kwargs: pytest.fail("injected runner was bypassed"),
    )
    fw = make_framework(tmp_path)
    fw.command_runner = _BackgroundRunner()
    fw.register_module("test/background_runner", _BackgroundRunnerModule)

    result = fw.execute_request(ExecutionRequest(
        module_path="test/background_runner", operation_name="launch",
        options={"RHOST": "192.0.2.21"}, background=True,
        run_dir=str(tmp_path / "background-complete"),
    ))
    completed = result.handle.wait(timeout=1)

    assert completed is result
    assert completed.outcome is ExecutionOutcome.SUCCESS
    assert completed.success is True and completed.exit_code == 0
    assert completed.finished_at is not None
    assert fw.command_runner.handles[0].returncode == 0


def test_concurrent_background_broker_runs_keep_runner_handles_and_provenance_isolated(
        tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("background broker run bypassed injected command runner")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    fw = make_framework(tmp_path)
    fw.register_module("test/background_runner", _BackgroundRunnerModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter(
        "test/background_runner", _BackgroundRunnerModule, operation="launch",
    ))
    broker = ExecutionBroker(reg)
    runner = _BackgroundRunner()
    runtime = Runtime(
        framework=fw, command_runner=runner, output_dir=tmp_path / "broker-runs",
    )
    invocations = [
        ("192.0.2.31", "account-31"),
        ("192.0.2.32", "account-32"),
    ]

    def execute(invocation):
        target, account_ref = invocation
        return broker.run(
            "module/test/background_runner#launch", runtime,
            target_or_finding={"type": "network", "ip": target},
            credential_ref={
                "account_ref": account_ref, "username": "alice",
                "domain": "lab.test", "auth_scope": "domain",
                "password": "private-password",
            },
            inputs={"RHOST": target}, engagement_id="engagement-concurrent",
            approval_id=f"approval-{target}",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(execute, invocations))

    assert all(result.status == "running" for result in results)
    assert {tuple(call["argv"]) for call in runner.calls} == {
        ("never-real-tool", "192.0.2.31"),
        ("never-real-tool", "192.0.2.32"),
    }
    assert all(call["cwd"] == str(tmp_path / "broker-runs") for call in runner.calls)
    assert all(call["env"] is None for call in runner.calls)
    assert all(call["stdout_closed"]() and call["stderr_closed"]()
               for call in runner.calls)
    executions = [broker.private(result.job_id)["execution"] for result in results]
    assert len({item["request_id"] for item in executions}) == 2
    assert {tuple(item["targets"]) for item in executions} == {
        ("192.0.2.31", "lab.test"),
        ("192.0.2.32", "lab.test"),
    }
    assert {item["auth_context"]["account_ref"] for item in executions} == {
        "account-31", "account-32",
    }
    assert {item["approval_id"] for item in executions} == {
        "approval-192.0.2.31", "approval-192.0.2.32",
    }
    for handle in runner.handles:
        handle.terminate()
    broker.release_all()


def test_broker_runs_validation_technique_end_to_end(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    runner = ScriptedLapsRunner()
    result = broker.run("validation/LAPS", _tech_runtime(tmp_path, runner=runner),
                        target_or_finding={"host": "dc01.lab.local"})
    assert result.status == "complete" and result.surface_kind == "technique"
    assert result.to_dict()["result"]["schema"] == "proof.v1"
    assert runner.calls, "the technique actually executed"


# ------------------------------------------------------------------ gates
def test_authorizer_denied_is_safe_incomplete_and_does_not_execute(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    runner = ScriptedLapsRunner()
    rt = _tech_runtime(tmp_path, runner=runner, authorized=False)
    result = broker.run("validation/LAPS", rt,
                        target_or_finding={"host": "dc01.lab.local"})
    assert result.status == "incomplete"
    body = result.to_dict()["result"]
    assert body["allowed"] is False and body["reason"] == "authorizer_denied"
    assert not runner.calls, "a denied run must NOT execute"
    assert broker.private(result.job_id) is None       # nothing stashed out-of-band


def test_destructive_gate_denies_unless_confirmed(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("DESTRUCTIVE-TEST", _DestructiveTech))
    broker = ExecutionBroker(reg)
    rt = _tech_runtime(tmp_path)

    denied = broker.run("validation/DESTRUCTIVE-TEST", rt,
                        target_or_finding={"host": "dc01.lab.local"},
                        confirm_destructive=False)
    assert denied.status == "incomplete"
    assert denied.to_dict()["result"]["reason"] == "destructive_unconfirmed"

    confirmed = broker.run("validation/DESTRUCTIVE-TEST", _tech_runtime(tmp_path),
                           target_or_finding={"host": "dc01.lab.local"},
                           confirm_destructive=True)
    assert confirmed.status == "complete"


def _scope_broker(tmp_path, include, **eng):
    fw = make_framework(tmp_path)
    fw.register_module("test/scope", _ScopeModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/scope", _ScopeModule))
    broker = ExecutionBroker(reg, policy=_engagement(PolicyEngine(), include, **eng))
    return fw, broker


def test_engagement_policy_denies_out_of_scope(tmp_path):
    fw, broker = _scope_broker(tmp_path, ["10.0.0.0/24"])
    ok = broker.run("module/test/scope", Runtime(framework=fw),
                    inputs={"RHOST": "10.0.0.5"}, engagement_id="e1",
                    target_or_finding={"ip": "10.0.0.5"})
    assert ok.status == "success"
    denied = broker.run("module/test/scope", Runtime(framework=fw),
                        inputs={"RHOST": "192.168.1.9"}, engagement_id="e1",
                        target_or_finding={"ip": "192.168.1.9"})
    body = denied.to_dict()["result"]
    assert denied.status == "incomplete"
    assert body["reason"] == "policy_denied" and body["code"] == "out_of_scope"


# ------------------------------------------------------------------ security-review findings
def test_blocker1_policy_always_enforced_without_engagement_id(tmp_path):
    """A configured enforcing policy must gate EVERY run; a missing engagement_id
    fails closed (not silently executes)."""
    fw, broker = _scope_broker(tmp_path, ["10.0.0.0/24"])
    result = broker.run("module/test/scope", Runtime(framework=fw),
                        inputs={"RHOST": "10.0.0.5"})         # NO engagement_id
    assert result.status == "incomplete"
    body = result.to_dict()["result"]
    assert body["reason"] == "policy_denied" and body["code"] == "missing_engagement"


def test_blocker2_submitted_input_target_is_authorized(tmp_path):
    """An out-of-scope target supplied via module INPUTS (not the authorized target
    context) must be caught -- old code only authorized the target context."""
    fw, broker = _scope_broker(tmp_path, ["10.0.0.0/24"])
    denied = broker.run("module/test/scope", Runtime(framework=fw),
                        inputs={"RHOST": "192.168.1.9"}, engagement_id="e1")
    assert denied.to_dict()["result"]["code"] == "out_of_scope"
    ok = broker.run("module/test/scope", Runtime(framework=fw),
                    inputs={"RHOST": "10.0.0.5"}, engagement_id="e1")
    assert ok.status == "success"


def test_blocker2_partial_overlap_target_conflict_is_rejected(tmp_path):
    """A submitted target set that is only PARTIALLY in the bound context
    ({in_scope, out_of_scope}) must be rejected (not pass the old isdisjoint check)."""
    fw = make_framework(tmp_path)
    fw.register_module("test/scope", _ScopeModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/scope", _ScopeModule))
    broker = ExecutionBroker(reg)                      # broker-level guard, no policy
    result = broker.run("module/test/scope", Runtime(framework=fw),
                        target_or_finding={"ip": "10.0.0.5"},
                        inputs={"RHOST": "10.0.0.5,203.0.113.99"})
    assert result.status == "incomplete"
    assert result.to_dict()["result"]["reason"] == "target_conflict"


def test_validation_secondary_target_does_not_conflict_with_primary_context():
    """A validation capability may contact a CA and a different DC/reauth host.

    The declared TARGET_PARAM is the only alias of the bound target context;
    secondary target_host parameters remain policy targets, not conflicts.
    """
    broker = ExecutionBroker(CapabilityRegistry())
    spec = SimpleNamespace(
        surface_kind="technique", metadata={"technique": "ADCS-ESC6"},
    )
    prepared = SimpleNamespace(schema=lambda: [
        SimpleNamespace(name="ca_host", kind="target_host", default="192.0.2.10"),
        SimpleNamespace(name="target_host", kind="target_host", default="192.0.2.20"),
    ])
    assert not broker._target_conflict(
        spec, prepared, {"host": "192.0.2.10"},
        {"ca_host": "192.0.2.10", "target_host": "192.0.2.20"},
    )
    assert broker._target_conflict(
        spec, prepared, {"host": "192.0.2.10"},
        {"ca_host": "192.0.2.99", "target_host": "192.0.2.20"},
    )


def test_blocker2_unclassified_target_fails_closed_under_policy(tmp_path):
    """A free-form target-bearing input the broker cannot classify must FAIL CLOSED
    under enforced policy -- never authorize only the visible subset."""
    fw = make_framework(tmp_path)
    fw.register_module("test/hosts", _FreeformHostsModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/hosts", _FreeformHostsModule))
    broker = ExecutionBroker(reg, policy=_engagement(PolicyEngine(), ["10.0.0.0/24"]))
    denied = broker.run("module/test/hosts", Runtime(framework=fw),
                        inputs={"HOSTS": "203.0.113.99"}, engagement_id="e1")
    assert denied.status == "incomplete"
    assert denied.to_dict()["result"]["reason"] == "unclassified_target"


def test_round3_module_proxy_destination_fails_closed(tmp_path):
    """A module PROXY destination (not a TARGET_KEYS key) fails closed under policy."""
    fw = make_framework(tmp_path)
    fw.register_module("test/proxy", _ProxyModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/proxy", _ProxyModule))
    broker = ExecutionBroker(reg, policy=_engagement(PolicyEngine(), ["10.0.0.0/24"]))
    denied = broker.run("module/test/proxy", Runtime(framework=fw),
                        inputs={"RHOST": "10.0.0.5", "PROXY": "203.0.113.99"},
                        engagement_id="e1")
    assert denied.to_dict()["result"]["reason"] == "unclassified_target"


def test_round3_technique_freeform_hosts_param_fails_closed(tmp_path):
    """A technique free-form ``hosts`` destination param (SHARE-LOOT/SIGNING-RELAY
    shape) fails closed under enforced policy."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("HOSTS-PARAM-TEST", _HostsParamTech))
    policy = _engagement(PolicyEngine(), ["dc01.lab.local", "lab.local", "10.0.0.1"])
    broker = ExecutionBroker(reg, policy=policy)
    denied = broker.run("validation/HOSTS-PARAM-TEST", _tech_runtime(tmp_path),
                        target_or_finding={"host": "dc01.lab.local"},
                        inputs={"hosts": "203.0.113.99"}, engagement_id="e1")
    assert denied.to_dict()["result"]["reason"] == "unclassified_target"


def test_round3_credential_ref_kdc_override_is_authorized(tmp_path):
    """A credential_ref kdc_host override (merged onto the config by the adapter) is
    folded into the authorized set, so an out-of-scope override is denied."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("NOPARAM-TEST", _NoParamTech))
    policy = _engagement(PolicyEngine(), ["dc01.lab.local", "lab.local", "10.0.0.1"])
    broker = ExecutionBroker(reg, policy=policy)
    denied = broker.run("validation/NOPARAM-TEST", _tech_runtime(tmp_path),
                        target_or_finding={"host": "dc01.lab.local"},
                        credential_ref={"username": "u", "kdc_host": "203.0.113.50"},
                        engagement_id="e1")
    body = denied.to_dict()["result"]
    assert body["reason"] == "policy_denied" and body["code"] == "out_of_scope"
    # control: an in-scope kdc_host override is authorized (runs)
    ok = broker.run("validation/NOPARAM-TEST", _tech_runtime(tmp_path),
                    target_or_finding={"host": "dc01.lab.local"},
                    credential_ref={"username": "u", "kdc_host": "10.0.0.1"},
                    engagement_id="e1")
    assert ok.status == "complete"


def test_round3_authorizer_verdict_must_be_a_real_string(tmp_path):
    """A forged-__eq__ verdict object that compares equal to 'approved' must NOT pass
    the authorizer gate (type(verdict) is str is required)."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)

    class _ForgedVerdict:
        def __eq__(self, other):
            return True
        def __hash__(self):
            return 0

    class _ForgedAuthorizer:
        def authorize(self, op, detail):
            return _ForgedVerdict()

    runner = ScriptedLapsRunner()
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=runner)
    rt.authorizer = _ForgedAuthorizer()
    result = broker.run("validation/LAPS", rt, target_or_finding={"host": "dc01.lab.local"})
    assert result.to_dict()["result"]["reason"] == "authorizer_denied"
    assert not runner.calls


def test_blocker2_validation_config_target_is_authorized(tmp_path):
    """A technique's effective dc_ip (from ValidationConfig) must be authorized, even
    when the finding host is in scope -- old code ignored the config target."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    policy = _engagement(PolicyEngine(), ["dc01.lab.local", "lab.local"])   # dc_ip NOT in scope
    broker = ExecutionBroker(reg, policy=policy)
    rt = _tech_runtime(tmp_path, dc_ip="10.9.9.9")
    denied = broker.run("validation/LAPS", rt, engagement_id="e1",
                        target_or_finding={"host": "dc01.lab.local"})
    body = denied.to_dict()["result"]
    assert body["reason"] == "policy_denied" and body["code"] == "out_of_scope"


def test_blocker2_conflicting_target_alias_is_rejected(tmp_path):
    """A submitted primary target that disagrees with the authorized target context
    is rejected before anything runs (authorize-one / run-another)."""
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/slice_enum", SliceEnumModule,
                                         operation="scan"))
    broker = ExecutionBroker(reg)                      # no policy -> guard is broker-level
    result = broker.run("module/test/slice_enum#scan", Runtime(framework=fw),
                        target_or_finding={"ip": "10.0.0.5"},
                        inputs={"RHOST": "10.0.0.6"})
    assert result.status == "incomplete"
    assert result.to_dict()["result"]["reason"] == "target_conflict"


def test_high1_technique_requires_explicit_authorizer(tmp_path):
    """A missing or malformed authorizer verdict is DENIED (no implicit allow)."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    runner = ScriptedLapsRunner()
    # no authorizer injected -> runtime.authorizer is None
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=runner)
    result = broker.run("validation/LAPS", rt, target_or_finding={"host": "dc01.lab.local"})
    assert result.to_dict()["result"]["reason"] == "authorizer_required"
    assert not runner.calls

    class _MalformedAuthorizer:
        def authorize(self, op, detail):
            return None            # not "approved"/"not_required"
    rt2 = make_runtime(validation_config=make_validation_config(tmp_path),
                       command_runner=ScriptedLapsRunner())
    rt2.authorizer = _MalformedAuthorizer()
    result2 = broker.run("validation/LAPS", rt2, target_or_finding={"host": "dc01.lab.local"})
    assert result2.to_dict()["result"]["reason"] == "authorizer_denied"

    class _RaisingAuthorizer:
        def authorize(self, op, detail):
            raise RuntimeError("authz blew up")
    rt3 = make_runtime(validation_config=make_validation_config(tmp_path),
                       command_runner=ScriptedLapsRunner())
    rt3.authorizer = _RaisingAuthorizer()
    result3 = broker.run("validation/LAPS", rt3, target_or_finding={"host": "dc01.lab.local"})
    assert result3.to_dict()["result"]["reason"] == "authorizer_denied"


def test_high2_destructive_confirmation_is_strict_true(tmp_path):
    """A truthy-but-not-True confirm value does NOT confirm (string 'false', int 1)."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("DESTRUCTIVE-TEST", _DestructiveTech))
    broker = ExecutionBroker(reg)
    for bad in ("false", "true", 1, "yes"):
        result = broker.run("validation/DESTRUCTIVE-TEST", _tech_runtime(tmp_path),
                            target_or_finding={"host": "dc01.lab.local"},
                            confirm_destructive=bad)
        assert result.to_dict()["result"]["reason"] == "destructive_unconfirmed"


def test_high3_destructive_posture_forces_elevated_risk(tmp_path):
    """A destructive technique must not satisfy a low-risk-only contract via name
    heuristics -- the broker forces a critical risk, so approval is required."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("DESTRUCTIVE-TEST", _DestructiveTech))
    policy = _engagement(PolicyEngine(), ["dc01.lab.local", "lab.local", "10.0.0.1"],
                         risks=("passive", "low"))
    broker = ExecutionBroker(reg, policy=policy)
    result = broker.run("validation/DESTRUCTIVE-TEST", _tech_runtime(tmp_path),
                        target_or_finding={"host": "dc01.lab.local"},
                        engagement_id="e1", confirm_destructive=True)
    body = result.to_dict()["result"]
    assert body["reason"] == "policy_denied" and body["code"] == "approval_required"


def test_high4_run_return_value_exposes_no_private(tmp_path):
    """run() returns a PUBLIC-only DTO with no private accessor; private products are
    reachable ONLY via broker.private(job_id)."""
    fw = make_framework(tmp_path)
    fw.register_module("test/sentinel", SentinelStdoutModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/sentinel", SentinelStdoutModule))
    broker = ExecutionBroker(reg)
    result = broker.run("module/test/sentinel", Runtime(framework=fw))
    assert isinstance(result, PublicJobResult)
    assert not hasattr(result, "private") and not hasattr(result, "release_private")
    assert SENTINEL_STDOUT not in json.dumps(result.to_dict())
    # privileged retrieval only, and only from the broker
    assert SENTINEL_STDOUT in json.dumps(broker.private(result.job_id), default=str)


def test_high5_run_never_raises_and_releases_reservation(tmp_path):
    """An unexpected (non-RegistryError) failure in the lifecycle becomes a fixed
    coded result with detail kept private; nothing escapes and no secret leaks."""
    fw = make_framework(tmp_path)
    fw.register_module("test/scope", _ScopeModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/scope", _ScopeModule))

    class _ExplodingPolicy:
        enforce = True
        def authorize(self, request, *, targets=None, reserve=True):
            raise RuntimeError("secret boom 9XYZ in policy")
        def release(self, *a, **k):
            pass

    broker = ExecutionBroker(reg, policy=_ExplodingPolicy())
    result = broker.run("module/test/scope", Runtime(framework=fw),
                        inputs={"RHOST": "10.0.0.5"}, engagement_id="e1")
    body = result.to_dict()["result"]
    assert result.status == "error" and body["error_code"] == "run_failed"
    assert "boom" not in json.dumps(result.to_dict())


def test_high3_run_never_raises_on_unrenderable_exception(tmp_path):
    """Even an exception whose __repr__/__str__ themselves raise must not escape
    run(): diagnostic rendering is exception-safe and a coded result is returned."""
    fw = make_framework(tmp_path)
    fw.register_module("test/scope", _ScopeModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/scope", _ScopeModule))

    class _BadExc(Exception):
        def __repr__(self):
            raise RuntimeError("repr boom")
        def __str__(self):
            raise RuntimeError("str boom")

    class _ReprRaisingPolicy:
        enforce = True
        def authorize(self, request, *, targets=None, reserve=True):
            raise _BadExc()
        def release(self, *a, **k):
            pass

    broker = ExecutionBroker(reg, policy=_ReprRaisingPolicy())
    result = broker.run("module/test/scope", Runtime(framework=fw),
                        inputs={"RHOST": "10.0.0.5"}, engagement_id="e1")
    assert result.status == "error"
    assert result.to_dict()["result"]["error_code"] == "run_failed"


def test_high2_malformed_policy_decision_fails_closed(tmp_path):
    """A non-raising policy return is NOT implicit authorization; allowed-False and a
    malformed decision both DENY, and any reservation is released."""
    fw = make_framework(tmp_path)
    fw.register_module("test/scope", _ScopeModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/scope", _ScopeModule))

    class _FakePolicy:
        enforce = True
        def __init__(self, decision):
            self.decision = decision
            self.released = []
        def authorize(self, request, *, targets=None, reserve=True):
            return self.decision
        def release(self, engagement_id, reservation):
            self.released.append((engagement_id, reservation))

    # allowed: False (with a reservation that must be released)
    p1 = _FakePolicy({"allowed": False, "reservation": "res-1"})
    r1 = ExecutionBroker(reg, policy=p1).run(
        "module/test/scope", Runtime(framework=fw),
        inputs={"RHOST": "10.0.0.5"}, engagement_id="e1")
    assert r1.status == "incomplete"
    assert r1.to_dict()["result"]["reason"] == "policy_denied"
    assert p1.released == [("e1", "res-1")]

    # malformed decision (not a dict) -> denied, nothing executed
    p2 = _FakePolicy(None)
    r2 = ExecutionBroker(reg, policy=p2).run(
        "module/test/scope", Runtime(framework=fw),
        inputs={"RHOST": "10.0.0.5"}, engagement_id="e1")
    assert r2.status == "incomplete"
    assert r2.to_dict()["result"]["code"] == "malformed_decision"
    assert p2.released == []


def test_high1_variant_mutating_requires_confirmation_and_elevated_risk(tmp_path):
    """NTLM-RELAY is statically mutating=False but mutates for mode=ldap_rbcd, so the
    broker treats it as mutating for BOTH the confirmation gate and the risk floor."""
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("NTLM-RELAY", EXECUTORS["NTLM-RELAY"]))
    broker = ExecutionBroker(reg)
    rt = _tech_runtime(tmp_path)
    denied = broker.run("validation/NTLM-RELAY", rt,
                        target_or_finding={"host": "dc01.lab.local"},
                        confirm_destructive=False)
    assert denied.to_dict()["result"]["reason"] == "destructive_unconfirmed"
    # risk floor: the static-read-only technique is risk-elevated by the broker
    spec = reg.describe("validation/NTLM-RELAY")
    assert ExecutionBroker._is_mutating(spec) is True
    assert ExecutionBroker._risk(spec) == "high"


def test_reservation_is_released_between_sequential_runs(tmp_path):
    """A successful run releases its policy reservation, so a concurrency budget of 1
    does not block the next run."""
    fw, broker = _scope_broker(tmp_path, ["10.0.0.0/24"], max_concurrency=1)
    for _ in range(3):
        result = broker.run("module/test/scope", Runtime(framework=fw),
                            inputs={"RHOST": "10.0.0.5"}, engagement_id="e1")
        assert result.status == "success"


# ------------------------------------------------------------------ credential resolver
def test_resolver_supplied_produces_both_world_keys():
    r = CredentialResolver()
    pw = r.resolve({"username": "joe", "domain": "lab.local", "password": "PwSecret!1"})
    assert pw.credential_ref["username"] == "joe"
    assert pw.credential_ref["domain"] == "lab.local"
    assert pw.credential_ref["password"] == "PwSecret!1"
    assert pw.secret_type == "password" and pw.source == "supplied"
    assert pw.handle.channel == CAP_PASSWORD and pw.handle.value == "PwSecret!1"
    assert "PwSecret!1" not in json.dumps(pw.to_public())
    assert pw.to_public()["has_secret"] is True

    nh = r.resolve({"user": "svc$", "domain": "lab.local", "nt_hash": "a" * 32})
    assert nh.credential_ref["hash"] == "a" * 32          # module spelling
    assert nh.credential_ref["nt_hash"] == "a" * 32       # validation spelling
    assert nh.handle.channel == CAP_NT_HASH and nh.handle.is_machine is True

    aes = r.resolve({"user": "svc", "domain": "lab.local", "aes_key": "b" * 32})
    assert aes.credential_ref["aes_key"] == "b" * 32      # shared module/validation spelling
    assert aes.secret_type == "aeskey" and aes.handle.value == "b" * 32
    assert "b" * 32 not in json.dumps(aes.to_public())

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
    with pytest.raises(CredentialResolutionError):
        CredentialResolver().resolve({"index": 0})


def test_ccache_activation_is_per_runtime_and_removes_material(tmp_path):
    class PendingHandle:
        pid = 4200

        def __init__(self):
            self.returncode = None
            self.done = Event()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.done.wait(timeout)
            return self.returncode

        def terminate(self):
            self.returncode = -15
            self.done.set()

    class Runner:
        default_timeout = 10

        def __init__(self):
            self.seen = []
            self.started = []

        def run(self, argv, *, env=None, **kwargs):
            cache = Path(env["KRB5CCNAME"])
            self.seen.append((cache, cache.read_bytes(), dict(env)))
            return "ok"

        def start(self, argv, *, env=None, **kwargs):
            cache = Path(env["KRB5CCNAME"])
            self.started.append((cache, cache.read_bytes(), dict(env)))
            return PendingHandle()

    runner = Runner()
    runtime = Runtime(output_dir=tmp_path / "run", command_runner=runner)
    handle = Credential(
        state=states.S0_USER_CREDS, channel=CAP_CCACHE,
        value=base64.b64encode(b"private-cache").decode(), principal="alice",
        domain="lab.local", secret_type="ccache", source_technique="OPERATOR",
    )
    resolved = ResolvedCredential(
        credential_ref={"username": "alice", "domain": "lab.local",
                        "use_kerberos_cache": True},
        handle=handle, principal="alice", domain="lab.local",
        secret_type="ccache", source="store",
    )

    with activate_credential(runtime, resolved) as reference:
        assert reference["use_kerberos_cache"] is True
        runtime.command_runner.run(["tool"])
        background = runtime.command_runner.start(["tool"])
        cache = runner.seen[0][0]
        assert cache.exists()
        assert runner.seen[0][1] == b"private-cache"
        assert runner.started[0][0] == cache
        assert runner.started[0][1] == b"private-cache"
        assert background.pid == 4200
    assert runtime.command_runner is runner
    # The bearer file stays available for the asynchronous child, then the
    # lifecycle watcher removes it after cancellation/completion.
    assert cache.exists()
    background.terminate()
    deadline = time.monotonic() + 2
    while cache.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not cache.exists()


def test_resolved_ref_is_consumed_by_the_module_world(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("impacket/reqcred", RequiresTargetCredModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("impacket/reqcred", RequiresTargetCredModule))
    broker = ExecutionBroker(reg)
    res = CredentialResolver().resolve(
        {"username": "administrator", "domain": "lab.local", "password": OPERATOR_PASSWORD})
    result = broker.run("module/impacket/reqcred", Runtime(framework=fw),
                        target_or_finding={"ip": "10.0.0.5"},
                        credential_ref=res.credential_ref, inputs={})
    assert result.status == "success"
    private = broker.private(result.job_id)
    assert private["data"]["user"] == "administrator"
    assert private["data"]["rhost"] == "10.0.0.5"


def test_resolved_ref_is_accepted_by_the_validation_world(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    rt = _tech_runtime(tmp_path, username="", password=None)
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
    assert SENTINEL_STDOUT in json.dumps(broker.private(result.job_id), default=str)
    broker.release(result.job_id)
    assert broker.private(result.job_id) is None


def test_sentinel_credential_absent_from_validation_public_output(tmp_path):
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    broker = ExecutionBroker(reg)
    result = broker.run("validation/LAPS", _tech_runtime(tmp_path),
                        target_or_finding={"host": "dc01.lab.local"})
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
    from purplesploit.services.validation_jobs import PublicError
    with pytest.raises(PublicError):
        surface.run({"id": "validation/LAPS", "target": {"host": "dc01"}})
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
    assert composed_client.get("/api/v1/modules").status_code == 401
    assert composed_client.get("/api/v1/modules", headers=h).status_code == 200
    assert composed_client.get("/api/v1/validation/techniques").status_code == 401
    assert composed_client.get("/api/v1/validation/techniques", headers=h).status_code == 200
    cat = composed_client.get("/api/v1/registry/capabilities", headers=h)
    assert cat.status_code == 200
    body = cat.json()
    assert "technique" in body["surfaces"] and "module" in body["surfaces"]
    assert any(c["id"] == "validation/LAPS" for c in body["capabilities"])
    # BLOCKER-2(c): the default lab-open build has the broker's engagement policy OFF.
    assert composed_client.app.state.broker.policy is None


def test_build_application_enforce_policy_opt_in_wires_the_engine(tmp_path):
    from purplesploit.services.server import build_application
    app = build_application(api_token="production-fixture-token", data_dir=tmp_path,
                            agent_records={}, enforce_policy=True)
    broker = app.state.broker
    assert broker.policy is app.state.services.policy
    assert broker.policy is not None and broker.policy.enforce is True


def test_build_application_registry_run_is_coded_and_fail_closed(composed_client):
    h = {"Authorization": "Bearer production-fixture-token"}
    assert composed_client.post("/api/v1/registry/run", json={"id": "validation/LAPS"}).status_code == 401
    r = composed_client.post("/api/v1/registry/run", headers=h,
                             json={"id": "validation/LAPS", "target": {"host": "dc01"}})
    assert r.status_code == 422
    r2 = composed_client.post("/api/v1/registry/run", headers=h,
                              json={"id": "module/nope/nope", "inputs": {}})
    assert r2.status_code == 200
    assert r2.json()["result"]["error_code"] == "capability_not_found"
