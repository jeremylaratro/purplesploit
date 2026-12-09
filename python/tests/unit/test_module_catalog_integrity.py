"""Exhaustive integrity contract for every discovered module operation.

This deliberately iterates the live catalog instead of maintaining a hand-picked
fixture list. Any newly discovered command must resolve, declare valid fields,
prepare through the shared registry, and receive target/credential context through
the same canonical schema used by web, CLI, and TUI.
"""

from collections import Counter

from purplesploit.core.framework import Framework
from purplesploit.registry import Runtime, build_full_registry
from purplesploit.registry.loader import OPERATION_ONLY_MODULES


def test_every_module_command_has_one_valid_end_to_end_contract(tmp_path):
    framework = Framework()
    registry = build_full_registry(framework)
    runtime = Runtime(framework=framework, output_dir=tmp_path / "runs")
    registry_ids = set(registry.ids())
    expected_ids = set()
    target = {
        "type": "network", "name": "contract-target", "ip": "198.51.100.42",
    }
    credential = {
        "username": "contract-user", "password": "contract-password",
        "hash": "contract-hash", "domain": "CONTRACT",
        "dcip": "198.51.100.10", "dns": "198.51.100.11",
    }

    for path, metadata in framework.modules.items():
        module = metadata.instance(framework)
        manifest = module.get_operation_manifest()
        operation_ids = [item["id"] for item in manifest]
        assert not [key for key, count in Counter(operation_ids).items() if count > 1], path

        base_id = f"module/{path}"
        if path not in OPERATION_ONLY_MODULES:
            expected_ids.add(base_id)
        else:
            assert manifest, f"operation-only module has no executable operations: {path}"
        for operation in manifest:
            capability_id = f"{base_id}#{operation['id']}"
            expected_ids.add(capability_id)
            handler = operation.get("handler")
            if isinstance(handler, str):
                handler = getattr(module, handler, None)
            assert callable(handler), capability_id
            for field in (*operation.get("requires", ()), *operation.get("optional", ())):
                assert field in module.options, f"{capability_id}: unknown field {field}"

        capability_ids = [f"{base_id}#{item['id']}" for item in manifest]
        if path not in OPERATION_ONLY_MODULES:
            capability_ids.insert(0, base_id)
        for capability_id in capability_ids:
            assert capability_id in registry_ids
            prepared = registry.prepare(
                capability_id, runtime, target_or_finding=target,
                credential_ref=credential,
            )
            schema = {item.name: item for item in prepared.schema()}
            if "RHOST" in schema:
                assert schema["RHOST"].resolved is True
                assert schema["RHOST"].default == target["ip"]
            if "TARGET" in schema:
                assert schema["TARGET"].resolved is True
                assert schema["TARGET"].default == target["ip"]
            if "USERNAME" in schema:
                assert schema["USERNAME"].resolved is True
                assert schema["USERNAME"].default == credential["username"]
            for secret in ("PASSWORD", "HASH"):
                if secret in schema:
                    assert schema[secret].resolved is True
                    assert schema[secret].default is None
            operation_id = capability_id.partition("#")[2]
            if operation_id:
                selected = next(item for item in manifest if item["id"] == operation_id)
                for field in selected.get("requires", ()):
                    assert schema[field].required is True, f"{capability_id}: {field}"

    actual_module_ids = {item for item in registry_ids if item.startswith("module/")}
    assert actual_module_ids == expected_ids
    for path in OPERATION_ONLY_MODULES:
        base_id = f"module/{path}"
        assert base_id not in actual_module_ids
        assert any(item.startswith(base_id + "#") for item in actual_module_ids)


def test_every_capability_has_exactly_one_operational_posture(tmp_path):
    """A command cannot be simultaneously read-only and destructive."""
    framework = Framework()
    registry = build_full_registry(framework)

    for spec in registry.describe_all():
        metadata = spec.metadata
        flags = [
            metadata.get("read_only") is True,
            metadata.get("mutating") is True,
            metadata.get("destructive") is True,
        ]
        assert sum(flags) == 1, (spec.id, metadata)
