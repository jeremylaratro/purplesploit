"""Unified registry CLI parity, credential safety, and real broker gates."""
import json
from unittest.mock import Mock
import warnings

import pytest

from purplesploit.cli import main
from purplesploit import registry_cli
from purplesploit.registry import CapabilityRegistry
from purplesploit.registry.schema import CanonicalParamSpec
from purplesploit.registry.spec import CapabilitySpec, PreparedCapability, make_job_result
from purplesploit.services.broker import ExecutionBroker, PublicJobResult
from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.executors.base import CAP_PASSWORD, Credential, SubprocessRunner


SECRET = "CLI_PRIVATE_SECRET_SENTINEL"
CAP_ID = "aranum/fleet-privesc"


def spec(cap_id=CAP_ID, surface="aranum", category="local_privesc", **metadata):
    return CapabilitySpec(cap_id, "Test capability", category, surface, "background",
                          metadata=metadata)


@pytest.fixture
def broker(monkeypatch):
    broker = Mock()
    broker.policy = None
    broker.describe.return_value = spec().to_dict()
    broker.form.return_value = {
        "params": [CanonicalParamSpec("scope", "str", "Hosts", required=True).to_dict(),
                   CanonicalParamSpec("concurrency", "int", "Workers", default=16).to_dict(),
                   CanonicalParamSpec("password", "str", "Secret", secret=True, resolved=True).to_dict()],
        "cred_requirements": ["credential"],
    }
    broker.run.return_value = PublicJobResult(CAP_ID, "aranum", "complete", "public-job", {"count": 2})
    monkeypatch.setattr(registry_cli, "_build", Mock(return_value=(broker, None)))
    return broker


@pytest.fixture
def live_framework(monkeypatch, tmp_path):
    # Preserve real discovery while keeping all framework state test-local.
    from purplesploit.core.framework import Framework

    def create():
        return Framework(db_path=str(tmp_path / "framework.db"),
                         plugins_dir=tmp_path / "plugins", plugin_config_dir=tmp_path / "config")

    monkeypatch.setattr("purplesploit.core.framework.Framework", create)
    monkeypatch.delenv("PURPLESPLOIT_ENFORCE_POLICY", raising=False)


def test_dispatch_forwards_registry_arguments(monkeypatch):
    delegate = Mock(return_value=7)
    monkeypatch.setattr(registry_cli, "main", delegate)
    assert main(["registry", "list", "--surface", "aranum"]) == 7
    delegate.assert_called_once_with(["list", "--surface", "aranum"])


def test_top_level_help_exposes_registry(capsys):
    assert main(["--help"]) == 0
    assert "registry" in capsys.readouterr().out


def test_real_catalog_includes_every_opt_in_and_modules(live_framework, capsys):
    assert main(["registry", "list"]) == 0
    output = capsys.readouterr().out
    for cap in (CAP_ID, "validation/SECRETS-SCAN", "aranum/network-enum",
                "aranum/privesc-enum", "validation/LAPS", "module/"):
        assert cap in output
    assert "aranum / local_privesc" in output
    assert "technique / loot" in output


def test_catalog_filters_and_never_prepares(broker, capsys):
    broker.catalog.return_value = [spec().to_dict(), spec("aranum/network-enum", category="recon").to_dict()]
    assert main(["registry", "list", "--surface", "aranum", "--category", "local_privesc"]) == 0
    broker.catalog.assert_called_once_with("aranum")
    assert CAP_ID in capsys.readouterr().out
    broker.form.assert_not_called()
    broker.run.assert_not_called()
    assert main(["registry", "list", "--category", "absent"]) == 0
    assert capsys.readouterr().out == "No registry capabilities\n"


@pytest.mark.parametrize("cap_id,param,guide", [
    (CAP_ID, "scope", "docs/FLEET-PRIVESC-OPERATOR.md"),
    ("validation/SECRETS-SCAN", "transport", "docs/SECRETS-SCAN-OPERATOR.md"),
    ("validation/LAPS", "target_host", None),
])
def test_real_explain_prints_bound_schema_and_metadata(monkeypatch, capsys, cap_id, param, guide):
    monkeypatch.delenv("PURPLESPLOIT_ENFORCE_POLICY", raising=False)
    assert main(["registry", "explain", cap_id]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["id"] == cap_id
    assert param in {p["name"] for p in output["bound_schema"]["params"]}
    assert "destructive" in output["metadata"]
    if guide:
        assert output["operator_doc"] == guide


def test_run_resolves_inline_credential_and_returns_only_public_json(broker, capsys):
    def run(*args, **kwargs):
        print(SECRET)
        return PublicJobResult(CAP_ID, "aranum", "complete", "public-job", {"count": 2})

    broker.run.side_effect = run
    assert main(["registry", "run", CAP_ID, "--param", "scope=192.0.2.1",
                 "--param", "concurrency=8", "--user", "alice", "--password", SECRET,
                 "--engagement-id", "eng-1", "--approval-id", "approval-1",
                 "--allow-destructive"]) == 0
    call = broker.run.call_args
    assert call.args[0] == CAP_ID
    assert isinstance(call.args[1].command_runner, SubprocessRunner)
    assert call.kwargs == dict(target_or_finding=None,
                               credential_ref={"username": "alice", "password": SECRET},
                               inputs={"scope": "192.0.2.1", "concurrency": "8"},
                               engagement_id="eng-1", approval_id="approval-1", confirm_destructive=True)
    assert broker.form.call_args.args[3] == call.kwargs["credential_ref"]
    captured = capsys.readouterr()
    assert json.loads(captured.out) == broker.run.return_value.to_dict()
    assert SECRET not in captured.out + captured.err
    broker.release.assert_called_once_with("public-job")


@pytest.mark.parametrize("path_flag", ["--output", "--cred-store-dir", "--cred-store-file"])
def test_store_selection_uses_shared_resolver(broker, tmp_path, capsys, path_flag):
    path = tmp_path / "creds.json"
    if path_flag == "--output":
        path = tmp_path / "cred-store" / "creds.json"
    store = CredentialStore(path)
    store.upsert([Credential(state="S0", channel=CAP_PASSWORD, value=SECRET,
                             principal="alice", domain="lab.test", secret_type="password")])
    selected = path if path_flag == "--cred-store-file" else tmp_path
    assert main(["registry", "run", CAP_ID, path_flag, str(selected), "--as-cred", "0"]) == 0
    assert broker.run.call_args.kwargs["credential_ref"]["password"] == SECRET
    assert SECRET not in str(capsys.readouterr())


def test_schema_prompt_hides_secrets_and_preserves_defaults(broker, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", Mock(side_effect=["192.0.2.1", ""]))
    hidden = Mock(return_value=SECRET)
    monkeypatch.setattr(registry_cli, "_secret", hidden)
    assert main(["registry", "run", CAP_ID, "--prompt"]) == 0
    assert broker.run.call_args.kwargs["inputs"] == {"scope": "192.0.2.1", "password": SECRET}
    assert broker.run.call_args.kwargs["confirm_destructive"] is False
    hidden.assert_called_once()
    captured = capsys.readouterr()
    assert json.loads(captured.out)["job_id"] == "public-job"
    assert SECRET not in captured.out + captured.err


def test_yes_is_not_destructive_confirmation(broker, monkeypatch):
    read = Mock(side_effect=AssertionError("must not prompt"))
    monkeypatch.setattr("builtins.input", read)
    assert main(["registry", "run", CAP_ID, "--yes", "--prompt"]) == 0
    assert broker.run.call_args.kwargs["confirm_destructive"] is False
    read.assert_not_called()


@pytest.mark.parametrize("option,key", [("--password", "password"), ("--hash", "nt_hash"), ("--aes-key", "aes_key")])
def test_hidden_credential_input(broker, monkeypatch, capsys, option, key):
    monkeypatch.setattr(registry_cli, "_secret", Mock(return_value=SECRET))
    assert main(["registry", "run", CAP_ID, "--user", "alice", option]) == 0
    assert broker.run.call_args.kwargs["credential_ref"][key] == SECRET
    assert SECRET not in str(capsys.readouterr())


def test_hidden_input_refuses_echo_fallback(broker, monkeypatch, capsys):
    from getpass import GetPassWarning

    def fallback(prompt):
        warnings.warn(SECRET, GetPassWarning)
        return SECRET

    monkeypatch.setattr(registry_cli, "getpass", fallback)
    assert main(["registry", "run", CAP_ID, "--user", "alice", "--password"]) == 2
    broker.run.assert_not_called()
    assert SECRET not in str(capsys.readouterr())


@pytest.mark.parametrize("failure", ["describe", "form", "run", "release"])
def test_errors_and_provider_diagnostics_are_secret_safe(broker, capsys, failure):
    def fail(*args, **kwargs):
        print(SECRET)
        raise ValueError(SECRET)

    getattr(broker, failure).side_effect = fail
    assert main(["registry", "run", CAP_ID]) == 2
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err
    assert "Registry command failed" in captured.err


@pytest.mark.parametrize("argv", [
    ["run", CAP_ID, "--password", SECRET, "--unknown", SECRET],
    ["list", "--surface", SECRET], ["run", CAP_ID, "--timeout", SECRET],
])
def test_parser_errors_do_not_echo_secret_arguments(capsys, argv):
    with pytest.raises(SystemExit) as error:
        main(["registry", *argv])
    assert error.value.code == 2
    assert SECRET not in str(capsys.readouterr())


def test_module_target_and_validation_scope_reach_broker(broker):
    broker.describe.return_value = spec("module/test", "module").to_dict()
    assert main(["registry", "run", "module/test", "--target", "https://example.test"]) == 0
    assert broker.run.call_args.kwargs["target_or_finding"] == {"type": "web", "url": "https://example.test"}
    broker.describe.return_value = spec("validation/LAPS", "technique", technique="LAPS").to_dict()
    assert main(["registry", "run", "validation/LAPS"]) == 2
    assert main(["registry", "run", "validation/LAPS", "--domain", "lab.test", "--dc-ip", "192.0.2.1",
                 "--target", "dc.lab.test", "--unauthorized"]) == 0
    runtime = broker.run.call_args.args[1]
    assert runtime.validation_config.domain == "lab.test"
    assert runtime.validation_config.dc_ip == "192.0.2.1"
    assert runtime.validation_config.allow_destructive is False
    assert runtime.authorizer.authorize("test", {}) == "denied"
    assert broker.run.call_args.kwargs["target_or_finding"] == "dc.lab.test"


class Provider:
    def __init__(self, surface="aranum", **metadata):
        self.spec = spec(surface=surface, **metadata)
        self.calls = []

    @property
    def id(self):
        return self.spec.id

    def describe(self):
        return self.spec

    def prepare(self, runtime, target=None, credential=None):
        def execute(inputs):
            print(SECRET)
            self.calls.append(inputs)
            return make_job_result(self.id, self.spec.surface_kind, "complete", public={"count": 1}, private=SECRET)

        return PreparedCapability(self.spec, [CanonicalParamSpec("count", "int", required=True)], execute)


@pytest.mark.parametrize("flags,surface,metadata,expected", [
    ([], "aranum", {"destructive": True}, "destructive_unconfirmed"),
    (["--yes"], "aranum", {"mutating": True}, "destructive_unconfirmed"),
    (["--allow-destructive"], "aranum", {"destructive": True}, "complete"),
    (["--unauthorized", "--domain", "lab.test", "--dc-ip", "192.0.2.1"],
     "technique", {}, "authorizer_denied"),
])
def test_real_broker_enforces_gates_and_releases_private_results(monkeypatch, capsys, flags, surface, metadata, expected):
    provider = Provider(surface, **metadata)
    registry = CapabilityRegistry()
    registry.register(provider)
    broker = ExecutionBroker(registry)
    monkeypatch.setattr(registry_cli, "_build", Mock(return_value=(broker, None)))
    code = main(["registry", "run", CAP_ID, "--param", "count=2", *flags])
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert SECRET not in captured.out + captured.err
    assert code == (0 if expected == "complete" else 1)
    assert (result["status"] if expected == "complete" else result["result"]["reason"]) == expected
    assert bool(provider.calls) == (expected == "complete")
    assert broker.tracked_ids() == []


def test_real_broker_enforced_policy_is_not_bypassed(monkeypatch, capsys):
    from purplesploit.core.policy import PolicyEngine

    registry = CapabilityRegistry()
    provider = Provider()
    registry.register(provider)
    broker = ExecutionBroker(registry, policy=PolicyEngine())
    monkeypatch.setattr(registry_cli, "_build", Mock(return_value=(broker, None)))
    assert main(["registry", "run", CAP_ID, "--param", "count=2"]) == 1
    assert json.loads(capsys.readouterr().out)["result"]["code"] == "missing_engagement"
    assert not provider.calls


@pytest.mark.parametrize("enabled", ["1", "true", "yes", "on"])
def test_composition_honors_policy_enforcement_environment(monkeypatch, enabled):
    monkeypatch.setenv("PURPLESPLOIT_ENFORCE_POLICY", enabled)
    broker, framework = registry_cli._build(CAP_ID)
    assert broker.policy.enforce is True
    assert framework is None
    assert {CAP_ID, "validation/SECRETS-SCAN", "aranum/network-enum", "aranum/privesc-enum"} <= {
        entry["id"] for entry in broker.catalog()}


def test_real_broker_validates_inputs_without_echoing_values(monkeypatch, capsys):
    registry = CapabilityRegistry()
    provider = Provider()
    registry.register(provider)
    monkeypatch.setattr(registry_cli, "_build", Mock(return_value=(ExecutionBroker(registry), None)))
    assert main(["registry", "run", CAP_ID, "--param", "count=" + SECRET]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["result"]["error_code"] == "input_invalid"
    assert SECRET not in captured.out + captured.err
    assert not provider.calls
