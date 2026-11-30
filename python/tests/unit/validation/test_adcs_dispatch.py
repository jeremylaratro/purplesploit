"""Every wired ADCS executor must be reachable through standalone dispatch."""
from __future__ import annotations

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import AuthorizedLabProvider, ExecutorContext
from purplesploit.validation.inputs import finding_from_inputs


@pytest.mark.parametrize("technique", [
    "ADCS-ESC1", "ADCS-ESC2", "ADCS-ESC3", "ADCS-ESC4", "ADCS-ESC5",
    "ADCS-ESC5-CA-COMPUTER", "ADCS-ESC6",
    "ADCS-ESC7", "ADCS-ESC7-PENDING", "ADCS-ESC9", "ADCS-ESC9-ACCOUNT-REWRITE",
    "ADCS-ESC10",
    "ADCS-ESC10-ACCOUNT-REWRITE", "ADCS-ESC13",
    "ADCS-ESC15", "ADCS-ESC15-CLIENT-AUTH", "ADCS-ESC16", "ADCS-ESC14-B",
    "ADCS-ESC14-C", "ADCS-ESC14-D", "ADCS-ESC14-C-USER", "ADCS-ESC14-D-USER",
])
def test_adcs_standalone_binding_reaches_plan(tmp_path, technique):
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.10",
                           username="operator", password="test-only")
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    executor = get_executor(technique)
    params = {} if technique == "ADCS-ESC5" else {"ca": "EXAMPLE-CA"}
    if technique in {"ADCS-ESC1", "ADCS-ESC2", "ADCS-ESC3", "ADCS-ESC4",
                     "ADCS-ESC9", "ADCS-ESC9-ACCOUNT-REWRITE",
                     "ADCS-ESC13", "ADCS-ESC15-CLIENT-AUTH", "ADCS-ESC14-B",
                     "ADCS-ESC14-C", "ADCS-ESC14-D",
                     "ADCS-ESC14-C-USER", "ADCS-ESC14-D-USER"}:
        params["template"] = "EngagementTemplate"
    if technique in {"ADCS-ESC14-B", "ADCS-ESC14-C", "ADCS-ESC14-D",
                     "ADCS-ESC14-C-USER", "ADCS-ESC14-D-USER"}:
        params["target_account"] = "mapped-user"
    if technique in {"ADCS-ESC9", "ADCS-ESC16"}:
        params["target_sid"] = "S-1-5-21-100-200-300-500"
    if technique in {"ADCS-ESC9-ACCOUNT-REWRITE", "ADCS-ESC10-ACCOUNT-REWRITE"}:
        params.update(account="enroller", account_credential="0")
    target = ("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
              if technique == "ADCS-ESC5" else "ca.example.test")
    finding = finding_from_inputs(ctx, executor, target=target, params=params)
    plan = executor.plan(ctx, finding)
    if technique == "ADCS-ESC5":
        assert finding.entity["pki_object_dn"] == target
    else:
        assert finding.entity["ca_host"] == "ca.example.test"
    assert plan.target["domain"] == "example.test"
    if technique != "ADCS-ESC5":
        assert plan.params["ca"].value == "EXAMPLE-CA"
