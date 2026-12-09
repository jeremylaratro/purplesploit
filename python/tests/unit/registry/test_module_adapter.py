"""Module adapter: options<->canonical mapping, public projection, session view."""
from __future__ import annotations

import pytest

from purplesploit.core.execution import ExecutionRequest
from purplesploit.registry import CapabilityRegistry, InputValidationError, Runtime
from purplesploit.registry.adapters import ModuleCapabilityAdapter
from purplesploit.registry.loader import register_framework_modules
from purplesploit.modules.deploy.ligolo import LigoloDeployModule

from ._helpers import (make_framework, make_runtime, SliceEnumModule,
                       ContextEchoModule, SentinelStdoutModule)


def _registry_with(fw, path, cls, operation=None):
    fw.register_module(path, cls)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter(path, cls, operation=operation))
    return reg


def test_options_map_to_canonical_schema(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/slice_enum", SliceEnumModule)
    prepared = reg.prepare("module/test/slice_enum", make_runtime(framework=fw))
    schema = {p.name: p for p in prepared.schema()}
    assert set(schema) == {"RHOST", "PORTS"}
    assert schema["RHOST"].required is True and schema["RHOST"].source == "module"
    assert schema["PORTS"].default == "445"


def test_prepare_detects_operation_and_runs_it(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/slice_enum", SliceEnumModule, operation="scan")
    prepared = reg.prepare("module/test/slice_enum#scan", make_runtime(framework=fw))
    result = prepared.submit({"RHOST": "10.0.0.5"})
    assert result.status == "success"
    # private raw result reflects the operation output
    assert result.private["data"]["host"] == "10.0.0.5"


def test_manifest_requires_are_required_on_every_surface(tmp_path):
    """Operation contracts, not a hand-maintained adapter list, drive schemas."""
    class RequiredOperationModule(ContextEchoModule):
        def get_operations(self):
            return [{
                "name": "Use explicit host", "handler": self.run,
                "requires": ["RHOST"],
            }]

    fw = make_framework(tmp_path)
    reg = _registry_with(
        fw, "test/required_operation", RequiredOperationModule,
        operation="run",
    )
    prepared = reg.prepare(
        "module/test/required_operation#run",
        make_runtime(framework=fw),
    )
    schema = {item.name: item for item in prepared.schema()}
    assert schema["RHOST"].required is True


def test_ligolo_smbexec_schema_excludes_ssh_only_inputs(tmp_path):
    """The selected transport publishes only inputs its handler can consume."""
    fw = make_framework(tmp_path)
    reg = _registry_with(
        fw, "deploy/ligolo", LigoloDeployModule,
        operation="deploy-via-smbexec",
    )
    prepared = reg.prepare(
        "module/deploy/ligolo#deploy-via-smbexec",
        make_runtime(framework=fw),
    )

    assert {item.name for item in prepared.schema()} == {
        "RHOST", "LOCAL_FILE", "USERNAME", "PASSWORD", "DOMAIN", "HASH",
        "LIGOLO_SERVER",
    }
    assert "SSH_KEY" not in prepared.cred_requirements


def test_operation_rejects_input_outside_its_manifest(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(
        fw, "deploy/ligolo", LigoloDeployModule,
        operation="deploy-via-smbexec",
    )
    prepared = reg.prepare(
        "module/deploy/ligolo#deploy-via-smbexec",
        make_runtime(framework=fw),
    )

    with pytest.raises(InputValidationError, match="SSH_KEY"):
        prepared.submit({"SSH_KEY": "/tmp/wrong-transport-key"})


def test_operation_filters_irrelevant_broker_context_from_request(tmp_path):
    class RequestOptionsModule(ContextEchoModule):
        def get_operations(self):
            return [{
                "name": "Run", "handler": self.run,
                "optional": ["RHOST"],
            }]

        def run(self):
            return {
                "success": True,
                "data": {"request_options": self.execution_request.options},
            }

    fw = make_framework(tmp_path)
    reg = _registry_with(
        fw, "test/request_options", RequestOptionsModule, operation="run",
    )
    runtime = Runtime(
        framework=fw,
        execution_request=ExecutionRequest(
            module_path="test/request_options",
            options={"RHOST": "192.0.2.1", "USERNAME": "irrelevant"},
        ),
    )

    result = reg.prepare(
        "module/test/request_options#run", runtime,
    ).submit({"RHOST": "192.0.2.2"})

    assert result.status == "success"
    assert result.private["data"]["request_options"] == {"RHOST": "192.0.2.2"}


def test_manifest_only_operation_is_executable(tmp_path):
    """Synthetic adapter operations advertised in the catalog must dispatch."""
    class ManifestOnlyModule(ContextEchoModule):
        def get_operations(self):
            return []

        def get_operation_manifest(self):
            return [{
                "id": "run", "name": "Run", "description": "Synthetic run",
                "handler": self.run, "requires": [], "optional": [],
                "interactive": False, "background": False,
            }]

    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/manifest_only", ManifestOnlyModule, operation="run")
    result = reg.prepare("module/test/manifest_only#run", make_runtime(framework=fw)).submit({})

    assert result.status == "success"
    assert result.private["data"]["seen_rhost"] is None


def test_loader_preserves_background_mode_into_catalog_and_request(tmp_path):
    class BackgroundOperationModule(ContextEchoModule):
        def get_operations(self):
            return [{
                "id": "background-run", "name": "Background Run",
                "handler": "run", "background": True,
            }]

        def run(self):
            return {
                "success": True,
                "data": {"request_background": self.execution_request.background},
            }

    fw = make_framework(tmp_path)
    fw.register_module("test/background_operation", BackgroundOperationModule)
    reg = CapabilityRegistry()
    register_framework_modules(reg, fw)
    cap_id = "module/test/background_operation#background-run"

    assert reg.describe(cap_id).execution_mode == "background"
    prepared = reg.prepare(cap_id, make_runtime(framework=fw))
    assert prepared.spec.execution_mode == "background"
    result = prepared.submit({})
    assert result.status == "success"
    assert result.private["data"]["request_background"] is True


def test_dynamic_background_option_reaches_execution_request(tmp_path):
    """Legacy per-run BACKGROUND remains effective through every frontend."""
    class DynamicBackgroundModule(ContextEchoModule):
        def _init_options(self):
            super()._init_options()
            self.options["BACKGROUND"] = {
                "value": "true", "default": "true", "required": False,
                "description": "Run asynchronously",
            }

        def run(self):
            return {
                "success": True,
                "data": {"request_background": self.execution_request.background},
            }

    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/dynamic_background", DynamicBackgroundModule)

    enabled = reg.prepare(
        "module/test/dynamic_background", make_runtime(framework=fw),
    ).submit({})
    disabled = reg.prepare(
        "module/test/dynamic_background", make_runtime(framework=fw),
    ).submit({"BACKGROUND": "false"})

    assert enabled.private["data"]["request_background"] is True
    assert disabled.private["data"]["request_background"] is False


def test_public_projection_excludes_raw_streams_and_module_strings(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/slice_enum", SliceEnumModule)
    prepared = reg.prepare("module/test/slice_enum", make_runtime(framework=fw))
    result = prepared.submit({"RHOST": "10.0.0.5"})
    public = result.public
    # only the typed allowlist is present (fixed enums/numbers/opaque code)
    assert set(public) == {"capability_id", "success", "outcome", "exit_code",
                           "observation_count", "error_code", "started_at",
                           "finished_at"}
    assert public["outcome"] in {"success", "failed", "timed_out", "cancelled",
                                 "running", "rejected", "error", "unknown"}
    # no raw streams, parsed payloads, OR module-controlled free-text strings
    for forbidden in ("stdout", "stderr", "output", "data", "raw_result", "parsed",
                      "error", "command", "argv_display", "tool", "artifact_refs"):
        assert forbidden not in public


def test_prepare_does_not_mutate_global_session(tmp_path):
    """prepare/submit uses a view; the real framework session stays empty."""
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/ctx_echo", ContextEchoModule)
    rt = make_runtime(framework=fw)
    before_targets = list(fw.session.targets.list())
    before_creds = list(fw.session.credentials.list())
    reg.prepare("module/test/ctx_echo", rt,
                {"type": "network", "ip": "10.1.1.1", "name": "a"},
                {"username": "alice", "password": "x"}).submit({})
    assert fw.session.targets.list() == before_targets  # unchanged
    assert fw.session.credentials.list() == before_creds
    assert fw.session.get_current_target() is None


def test_context_target_and_credential_reach_the_module(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/ctx_echo", ContextEchoModule)
    rt = make_runtime(framework=fw)
    result = reg.prepare("module/test/ctx_echo", rt,
                         {"type": "network", "ip": "10.2.2.2", "name": "b"},
                         {"username": "bob", "password": "x"}).submit({})
    assert result.private["data"]["seen_rhost"] == "10.2.2.2"
    assert result.private["data"]["seen_user"] == "bob"


def test_canonical_credential_fields_bind_all_module_aliases(tmp_path):
    class CredentialAliasModule(ContextEchoModule):
        def _init_options(self):
            names = (
                "USERNAME", "DOMAIN", "NTHASH", "HASH", "AESKEY", "AES_KEY",
                "DC_IP", "DCIP", "DC", "NAMESERVER", "DNS",
            )
            self.options = {
                name: {"value": None, "required": False,
                       "description": name, "default": None}
                for name in names
            }

    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/credential_aliases", CredentialAliasModule)
    prepared = reg.prepare(
        "module/test/credential_aliases", make_runtime(framework=fw),
        credential_ref={
            "username": "alice", "domain": "LAB.TEST",
            "nt_hash": "canonical-nt-hash", "hash": "legacy-hash",
            "aes_key": "canonical-aes-key",
            "dc_ip": "192.0.2.10", "dcip": "192.0.2.99",
            "dns_server": "192.0.2.53", "dns": "192.0.2.54",
        },
    )

    assert prepared._prebound == {
        "USERNAME": "alice", "DOMAIN": "LAB.TEST",
        "NTHASH": "canonical-nt-hash", "HASH": "canonical-nt-hash",
        "AESKEY": "canonical-aes-key", "AES_KEY": "canonical-aes-key",
        "DC_IP": "192.0.2.10", "DCIP": "192.0.2.10", "DC": "192.0.2.10",
        "NAMESERVER": "192.0.2.53", "DNS": "192.0.2.53",
    }
    assert prepared.cred_requirements == tuple(prepared._prebound)
    schema = {item.name: item for item in prepared.schema()}
    for name in ("NTHASH", "HASH", "AESKEY", "AES_KEY"):
        assert schema[name].secret is True
        assert schema[name].default is None
        assert schema[name].resolved is True
    for name in ("DC_IP", "DCIP", "DC", "NAMESERVER", "DNS"):
        assert schema[name].default == prepared._prebound[name]
        assert schema[name].resolved is True


def test_runtime_output_directory_reaches_module_execution_request(tmp_path):
    class RequestEchoModule(ContextEchoModule):
        def run(self):
            return {
                "success": True,
                "data": {"run_dir": self.execution_request.run_dir},
            }

    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/request_echo", RequestEchoModule)
    runtime = Runtime(framework=fw, output_dir=tmp_path / "registry-runs")
    result = reg.prepare("module/test/request_echo", runtime).submit({})
    assert result.private["data"]["run_dir"] == str(tmp_path / "registry-runs")
    assert (tmp_path / "registry-runs").is_dir()


def test_runtime_timeout_reaches_module_execution_request(tmp_path):
    class RequestEchoModule(ContextEchoModule):
        def run(self):
            return {
                "success": True,
                "data": {"timeout_s": self.execution_request.timeout_s},
            }

    class Runner:
        default_timeout = 17

    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/request_timeout", RequestEchoModule)
    runtime = Runtime(framework=fw, command_runner=Runner())
    result = reg.prepare("module/test/request_timeout", runtime).submit({})
    assert result.private["data"]["timeout_s"] == 17


def test_describe_is_static_for_module(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/slice_enum", SliceEnumModule)
    spec = reg.describe("module/test/slice_enum")
    assert spec.surface_kind == "module"
    assert spec.coarse_params == ()  # options materialize only at prepare
    assert spec.metadata["posture"] == "read_only"
    assert spec.metadata["destructive"] is False
    assert spec.metadata["mutating"] is False
    assert spec.metadata["read_only"] is True


def test_known_read_only_module_has_explicit_posture(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "recon/nmap_parser", SliceEnumModule)
    spec = reg.describe("module/recon/nmap_parser")
    assert spec.metadata["posture"] == "read_only"
    assert spec.metadata["read_only"] is True
    assert spec.metadata["mutating"] is False
    assert spec.metadata["destructive"] is False
