"""ESC9/ESC16 paired with ESC6: SID URL and mapped-principal proof checks."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from purplesploit.validation.executors import is_implemented
from purplesploit.validation.executors.base import RunResult
from purplesploit.validation.executors.adcs_esc1 import _RE_PFX_PATH, _RE_CCACHE
from purplesploit.validation.recommend import ParamValidationError
from .test_t2a1_adcs import _Runner, _setup


SID = "S-1-5-21-123-456-789-500"


def test_certipy_five_written_file_markers_are_parsed():
    assert _RE_PFX_PATH.search("Wrote certificate and private key to 'admin.pfx'").group(1) == "admin.pfx"
    assert _RE_CCACHE.search("Wrote credential cache to 'admin.ccache'").group(1) == "admin.ccache"


class _MappingRunner(_Runner):
    def __init__(self, *, san_sid=SID, principal="victim@example.test",
                 security_extension=False, esc16_flag=True, **kwargs):
        super().__init__(**kwargs)
        self.san_sid = san_sid
        self.principal = principal
        self.security_extension = security_extension
        self.esc16_flag = esc16_flag

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        if argv[:2] == ["certipy-ad", "find"]:
            self.calls.append(list(argv))
            (Path(cwd) / "ca-preflight_Certipy.json").write_text(json.dumps({
                "Certificate Authorities": {"0": {
                    "CA Name": "EXAMPLE-CA",
                    "[!] Vulnerabilities": {"ESC16": "SID extension disabled"}
                    if self.esc16_flag else {},
                }}}))
            return RunResult(0, stdout="Certipy find completed")
        result = super().run(argv, env=env, timeout=timeout, cwd=cwd)
        if argv[:2] != ["certipy-ad", "auth"] or result.returncode != 0:
            return result
        lines = [f"[*] SAN URL SID: '{self.san_sid}'",
                 f"[*] Using principal: '{self.principal}'"]
        if self.security_extension:
            lines.append("[*] Security Extension SID: 'S-1-5-21-123-456-789-999'")
        return RunResult(result.returncode, stdout=result.stdout + "\n" + "\n".join(lines))


@pytest.mark.parametrize("technique", ["ADCS-ESC9", "ADCS-ESC16"])
def test_mapping_path_requires_sid_and_proves_target_identity(tmp_path, technique):
    ex, ctx, finding, runner = _setup(tmp_path, technique, _MappingRunner())
    assert is_implemented(technique)
    assert finding.technique == technique
    assert ex.verified_recipe is (technique == "ADCS-ESC9")
    with pytest.raises(ParamValidationError, match="target_sid"):
        ex.plan(ctx, finding)
    plan = ex.plan(ctx, finding, {"target_sid": SID, "impersonate": "victim"})
    assert any("-sid " + SID in step for step in plan.steps_preview)
    result = ex.run_composable(ctx, finding, {"target_sid": SID, "impersonate": "victim"})
    receipt = result.receipt
    assert receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert result.complete
    assert any("-sid" in call for call in runner.calls)
    assert not list(tmp_path.glob("*.pfx")) and not list(tmp_path.glob("*.ccache"))
    assert "private-operator-password" not in json.dumps(receipt)


@pytest.mark.parametrize("change", [
    {"san_sid": "S-1-5-21-123-456-789-501"},
    {"principal": "operator@example.test"},
    {"security_extension": True},
])
@pytest.mark.parametrize("technique", ["ADCS-ESC9", "ADCS-ESC16"])
def test_mapping_mismatch_never_proves_target(tmp_path, technique, change):
    ex, ctx, finding, runner = _setup(tmp_path, technique, _MappingRunner(**change))
    result = ex.run_composable(ctx, finding, {"target_sid": SID, "impersonate": "victim"})
    assert result.receipt["terminal_fact"]["ok"] is False
    assert "cert_auth_failed" in result.receipt["errors"]
    assert not result.capabilities
    assert not any(call[0] == "nxc" for call in runner.calls)


def test_esc16_without_ca_flag_stops_before_enrollment(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC16", _MappingRunner(esc16_flag=False))
    receipt = ex.run(ctx, finding, {"target_sid": SID, "impersonate": "victim"})
    assert receipt["terminal_fact"] is None
    assert receipt["complete"] is False
    assert receipt["mutation"]["applied"] is False
    assert "ca_esc16_flag_unconfirmed" in receipt["errors"]
    assert not any(call[:2] == ["certipy-ad", "req"] for call in runner.calls)


@pytest.mark.parametrize("bad", ["", "S-1-5-21-1-2-3", "not-a-sid"])
def test_sid_validation_rejects_missing_or_malformed_values(tmp_path, bad):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC9", _MappingRunner())
    with pytest.raises(ParamValidationError, match="target_sid"):
        ex.plan(ctx, finding, {"target_sid": bad})
