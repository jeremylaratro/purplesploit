"""Review fixes: HIGH-1 (context satisfies required fields), MEDIUM-1 (input
coercion), MEDIUM-2 (no broken process-global)."""
from __future__ import annotations

import pytest

from purplesploit.core.module import ExternalToolModule
from purplesploit.registry import (CapabilityRegistry, Runtime, build_registry,
                                    InputValidationError, PreparedCapability,
                                    CapabilitySpec, make_job_result)
from purplesploit.registry.adapters import ModuleCapabilityAdapter
from purplesploit.registry.schema import CanonicalParamSpec

from ._helpers import make_framework, make_runtime, RequiresTargetCredModule


# -- HIGH-1: required RHOST/USERNAME satisfied by supplied target+credential -----
def test_required_fields_satisfied_by_context_fixture(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/needs", RequiresTargetCredModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/needs", RequiresTargetCredModule))
    prepared = reg.prepare(
        "module/test/needs", make_runtime(framework=fw),
        {"type": "network", "ip": "10.0.0.9", "name": "n"},
        {"username": "svc", "password": "pw"})
    # submit({}) must NOT raise InputValidationError: required fields are pre-bound.
    result = prepared.submit({})
    assert result.status == "success"
    assert result.private["data"]["rhost"] == "10.0.0.9"
    assert result.private["data"]["user"] == "svc"


def test_required_fields_missing_without_context_still_rejected(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/needs", RequiresTargetCredModule)
    reg = CapabilityRegistry()
    reg.register(ModuleCapabilityAdapter("test/needs", RequiresTargetCredModule))
    prepared = reg.prepare("module/test/needs", make_runtime(framework=fw))  # no ctx
    with pytest.raises(InputValidationError):
        prepared.submit({})


def test_real_psexec_submit_passes_validation_with_context(tmp_path, monkeypatch):
    """The review's exact repro: impacket/psexec + supplied target+cred + submit({})
    must clear validation (not 'RHOST: a value is required'). The launch is faked:
    this must never start an installed psexec against a host."""
    launched = []

    def fake_execute(self, command, timeout=None, background=False):
        launched.append(command)
        return {"success": False, "returncode": 1, "stdout": "", "stderr": ""}

    monkeypatch.setattr(ExternalToolModule, "check_tool_installed", lambda self: True)
    monkeypatch.setattr(ExternalToolModule, "execute_command", fake_execute)
    fw = make_framework(tmp_path)
    reg = build_registry(framework=fw)
    if "module/impacket/psexec" not in reg:
        pytest.skip("impacket/psexec not registered in this build")
    prepared = reg.prepare(
        "module/impacket/psexec", make_runtime(framework=fw),
        {"type": "network", "ip": "10.0.0.9", "name": "n"},
        {"username": "svc", "password": "pw", "domain": "lab.local"})
    result = prepared.submit({})
    assert result.surface_kind == "module"
    # Validation passed: the module got as far as launching, with the context values.
    assert launched == [["impacket-psexec", "lab.local/svc:pw@10.0.0.9"]]


# -- MEDIUM-1: input coercion ----------------------------------------------------
def _bool_prepared():
    spec = CapabilitySpec(id="x/y", name="y", category="c", surface_kind="module",
                          execution_mode="sync")
    params = [CanonicalParamSpec(name="flag", kind="bool", required=False)]
    return PreparedCapability(
        spec, params,
        lambda provided: make_job_result("x/y", "module", "success",
                                         {"provided": provided}))


def test_falsy_non_none_inputs_rejected():
    # MEDIUM-1: `inputs or {}` used to coerce [] / "" / 0 into {} and run anyway.
    for bad in ([], "", 0):
        with pytest.raises(InputValidationError):
            _bool_prepared().submit(bad)


def test_none_inputs_allowed_as_empty():
    result = _bool_prepared().submit(None)
    assert result.status == "success"


def test_boolean_vocabulary_enforced():
    with pytest.raises(InputValidationError):
        _bool_prepared().submit({"flag": "maybe"})
    assert _bool_prepared().submit({"flag": "yes"}).public["provided"]["flag"] is True
    assert _bool_prepared().submit({"flag": "off"}).public["provided"]["flag"] is False
    assert _bool_prepared().submit({"flag": False}).public["provided"]["flag"] is False


# -- MEDIUM-2: no broken process-global ------------------------------------------
def test_no_dangling_or_alternate_import_time_registry():
    # MEDIUM-2 strengthened: not just the old symbol names -- NO import-time
    # CapabilityRegistry instance may exist anywhere in the registry modules
    # (an alternate-name global would otherwise pass silently).
    import purplesploit.registry as reg_pkg
    import purplesploit.registry.registry as reg_mod
    import purplesploit.registry.loader as loader_mod
    assert not hasattr(reg_mod, "build_default_registry")
    assert not hasattr(reg_pkg, "get_default_registry")
    for module in (reg_pkg, reg_mod, loader_mod):
        instances = [name for name, value in vars(module).items()
                     if isinstance(value, CapabilityRegistry)]
        assert instances == [], f"import-time registry instance(s) in {module.__name__}: {instances}"


def test_build_registry_is_the_composition_root(tmp_path):
    fw = make_framework(tmp_path)
    reg = build_registry(framework=fw)
    # one explicit, fully-populated registry (both first-class worlds).
    assert len(reg) > 1
    assert reg.surfaces().get("technique", 0) >= 1
    # no throwaway provider ships by default (BLOCKER-2)
    assert reg.surfaces().get("aranum", 0) == 0
