"""Registry core: registration, discovery across both families, canonical schema."""
from __future__ import annotations

import pytest

from purplesploit.registry import (CapabilityRegistry, build_registry, Runtime,
                                    CanonicalParamSpec, CANONICAL_KINDS,
                                    from_module_option, from_validation_paramspec,
                                    DuplicateCapability, CapabilityNotFound)
from purplesploit.registry.adapters import (ExecutorCapabilityAdapter,
                                            ModuleCapabilityAdapter,
                                            AranumEnumCapabilityAdapter)
from purplesploit.validation.executors import REGISTRY as EXECUTORS
from purplesploit.validation.recommend import ParamSpec

from ._helpers import make_framework, SliceEnumModule


def test_canonical_superset_covers_both_vocabularies():
    # core scalar short forms + validation semantic kinds, all in one closed set.
    for kind in ("str", "int", "bool", "path", "url", "ip", "port", "list"):
        assert kind in CANONICAL_KINDS
    for kind in ("principal_name", "computer_name", "escalation_target",
                 "target_host", "spn", "share", "credential_selector", "free"):
        assert kind in CANONICAL_KINDS


def test_from_module_option_maps_parametertype():
    spec = from_module_option("RPORT", {"type": "port", "required": True,
                                        "description": "d", "default": 445})
    assert spec.kind == "port" and spec.required and spec.default == 445
    legacy = from_module_option("RHOST", {"value": None, "required": False,
                                          "description": "", "default": None})
    assert legacy.kind == "str"  # no 'type' -> str
    secret = from_module_option("PASSWORD", {"type": "string", "default": None})
    assert secret.secret is True


def test_from_validation_paramspec_passthrough_kind_and_default():
    ps = ParamSpec(name="target_host", kind="target_host", description="d",
                   recommended="dc01", rationale="r")
    spec = from_validation_paramspec(ps)
    assert spec.kind == "target_host" and spec.default == "dc01"
    assert spec.source == "validation" and spec.secret is False


def test_canonical_spec_rejects_unknown_kind():
    with pytest.raises(ValueError):
        CanonicalParamSpec(name="x", kind="not-a-kind")
    with pytest.raises(ValueError, match="credential_types require"):
        CanonicalParamSpec(name="x", kind="free", credential_types=("pfx",))
    with pytest.raises(ValueError, match="unknown credential material"):
        CanonicalParamSpec(name="x", kind="credential_selector",
                           credential_types=("unknown",))


def test_validation_credential_material_types_reach_the_public_schema():
    ps = ParamSpec(name="ca_credential", kind="credential_selector", description="d",
                   recommended="", rationale="r", required=False,
                   credential_types=("pfx",))
    spec = from_validation_paramspec(ps)
    assert spec.credential_types == ("pfx",)
    assert spec.to_dict()["credential_types"] == ["pfx"]


def test_registry_register_and_duplicate_guard():
    reg = CapabilityRegistry()
    p = ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"])
    reg.register(p)
    assert "validation/LAPS" in reg
    reg.register(p)  # same object -> idempotent
    with pytest.raises(DuplicateCapability):
        reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))


def test_registry_missing_capability_raises():
    reg = CapabilityRegistry()
    with pytest.raises(CapabilityNotFound):
        reg.describe("nope/x")


def test_build_registry_enumerates_both_families(tmp_path):
    fw = make_framework(tmp_path)
    fw.register_module("test/slice_enum", SliceEnumModule)
    reg = build_registry(framework=fw, discover=False)
    surfaces = reg.surfaces()
    assert surfaces.get("technique", 0) == len([t for t in EXECUTORS if t])
    assert surfaces.get("module", 0) >= 1
    # both first-class families present in the id space
    assert "validation/LAPS" in reg
    assert "module/test/slice_enum" in reg
    # the throwaway aranum spike is NOT in the default build (BLOCKER-2)
    assert surfaces.get("aranum", 0) == 0
    assert "aranum/network-enum" not in reg
    # ...but can be added explicitly
    reg2 = build_registry(framework=fw, discover=False, include_aranum=True)
    assert "aranum/network-enum" in reg2


def test_describe_is_static_and_coarse_for_validation():
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    spec = reg.describe("validation/LAPS")
    assert spec.surface_kind == "technique"
    assert spec.metadata["terminal_kind"] == "authn_success"
    assert spec.metadata["read_only"] is True  # LAPS is non-mutating
    assert spec.coarse_params == ()  # params not knowable without ctx+finding
