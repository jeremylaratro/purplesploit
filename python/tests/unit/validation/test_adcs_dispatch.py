"""Every wired ADCS executor must be reachable through standalone dispatch."""
from __future__ import annotations

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import AuthorizedLabProvider, ExecutorContext
from purplesploit.validation.inputs import finding_from_inputs


@pytest.mark.parametrize("technique", [
    "ADCS-ESC1", "ADCS-ESC2", "ADCS-ESC3", "ADCS-ESC4", "ADCS-ESC6",
    "ADCS-ESC7", "ADCS-ESC9", "ADCS-ESC10", "ADCS-ESC13",
    "ADCS-ESC15", "ADCS-ESC16",
])
def test_adcs_standalone_binding_reaches_plan(tmp_path, technique):
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.10",
                           username="operator", password="test-only")
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    executor = get_executor(technique)
    params = {"ca": "EXAMPLE-CA"}
    if technique in {"ADCS-ESC9", "ADCS-ESC16"}:
        params["target_sid"] = "S-1-5-21-100-200-300-500"
    finding = finding_from_inputs(ctx, executor, target="ca.example.test", params=params)
    plan = executor.plan(ctx, finding)
    assert finding.entity["ca_host"] == "ca.example.test"
    assert plan.target["domain"] == "example.test"
    assert plan.params["ca"].value == "EXAMPLE-CA"
