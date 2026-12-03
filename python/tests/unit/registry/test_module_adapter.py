"""Module adapter: options<->canonical mapping, public projection, session view."""
from __future__ import annotations

from purplesploit.registry import CapabilityRegistry, Runtime
from purplesploit.registry.adapters import ModuleCapabilityAdapter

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


def test_describe_is_static_for_module(tmp_path):
    fw = make_framework(tmp_path)
    reg = _registry_with(fw, "test/slice_enum", SliceEnumModule)
    spec = reg.describe("module/test/slice_enum")
    assert spec.surface_kind == "module"
    assert spec.coarse_params == ()  # options materialize only at prepare
