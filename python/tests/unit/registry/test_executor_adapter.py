"""Executor adapter: describe->prepare->submit; routes to run_composable (not execute)."""
from __future__ import annotations

import pytest

from purplesploit.registry import CapabilityRegistry, InputValidationError
from purplesploit.registry.adapters import ExecutorCapabilityAdapter
from purplesploit.validation.executors import REGISTRY as EXECUTORS

from ._helpers import (make_validation_config, make_runtime, ScriptedLapsRunner,
                       SENTINEL_LAPS)


def _laps_registry():
    reg = CapabilityRegistry()
    reg.register(ExecutorCapabilityAdapter("LAPS", EXECUTORS["LAPS"]))
    return reg


def test_prepare_returns_bound_schema_with_defaults(tmp_path):
    reg = _laps_registry()
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner())
    prepared = reg.prepare("validation/LAPS", rt, {"host": "dc01.lab.local"})
    names = {p.name for p in prepared.schema()}
    assert names == {"target_host", "computer_name", "local_admin"}
    defaults = prepared.defaults()
    assert defaults["target_host"] == "dc01.lab.local"
    assert defaults["computer_name"] == "dc01"         # derived from host label
    assert defaults["local_admin"] == "administrator"
    # all three carry validation provenance
    assert all(p.source == "validation" for p in prepared.schema())


def test_submit_full_path_returns_proof_receipt_only(tmp_path):
    reg = _laps_registry()
    runner = ScriptedLapsRunner()
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=runner)
    prepared = reg.prepare("validation/LAPS", rt, {"host": "dc01.lab.local"})
    result = prepared.submit({})
    assert result.surface_kind == "technique"
    assert result.status == "complete"
    # public payload is the proof.v1 receipt (adlab proof-truth schema)
    assert result.public.get("schema", "").endswith("proof.v1")
    assert result.public.get("technique") == "LAPS"
    assert result.public.get("complete") is True
    # the scripted recipe actually ran both steps
    assert [c[0] for c in runner.calls] == ["impacket-GetLAPSPassword", "nxc"]


def test_submit_entrypoint_is_run_composable(tmp_path, monkeypatch):
    """The adapter's execution entry point is run_composable (the scrubbing path).

    run_composable internally calls execute() to build+scrub the receipt; the
    contract is that the ADAPTER never reaches past run_composable into execute.
    """
    import purplesploit.validation.executors.laps as laps_mod

    seen = {"run_composable": 0}
    real_rc = laps_mod.LAPSExecutor.run_composable

    def spy_rc(self, ctx, finding, overrides=None):
        seen["run_composable"] += 1
        return real_rc(self, ctx, finding, overrides)

    monkeypatch.setattr(laps_mod.LAPSExecutor, "run_composable", spy_rc)
    reg = _laps_registry()
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner())
    prepared = reg.prepare("validation/LAPS", rt, {"host": "dc01.lab.local"})
    prepared.submit({})
    assert seen["run_composable"] == 1


def test_unknown_input_rejected(tmp_path):
    reg = _laps_registry()
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=ScriptedLapsRunner())
    prepared = reg.prepare("validation/LAPS", rt, {"host": "dc01.lab.local"})
    with pytest.raises(InputValidationError):
        prepared.submit({"not_a_param": "x"})


def test_operator_override_flows_through(tmp_path):
    reg = _laps_registry()
    runner = ScriptedLapsRunner()
    rt = make_runtime(validation_config=make_validation_config(tmp_path),
                      command_runner=runner)
    prepared = reg.prepare("validation/LAPS", rt, {"host": "10.0.0.1"})
    # host is an IP -> computer_name default is None (required to override)
    result = prepared.submit({"computer_name": "DC01", "local_admin": "admin2"})
    assert result.status == "complete"
    # the override reached the recipe argv
    read = next(c for c in runner.calls if c[0] == "impacket-GetLAPSPassword")
    assert "DC01" in read
