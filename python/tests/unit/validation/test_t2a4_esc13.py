"""ESC13 requires a linked policy and a real privilege delta."""
from __future__ import annotations

import json
import os
import stat
from dataclasses import replace
from pathlib import Path

from purplesploit.validation.credential_store import CredentialStore
from purplesploit.validation.identity import credential_scope
from purplesploit.validation.executors.base import RunResult
from .test_t2a1_adcs import _Runner, _setup


class _ESC13Runner(_Runner):
    def __init__(self, *, linked=True, baseline_admin=False):
        super().__init__()
        self.linked = linked
        self.baseline_admin = baseline_admin

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        if argv[:2] == ["certipy-ad", "find"]:
            self.calls.append(list(argv))
            (Path(cwd) / "esc13-preflight_Certipy.json").write_text(json.dumps({
                "Certificate Templates": {"0": {
                    "Template Name": "ESC13-Template",
                    "Linked Groups": ["CN=Privileged,DC=example,DC=test"]
                    if self.linked else [],
                    "[!] Vulnerabilities": {"ESC13": "linked group"}
                    if self.linked else {},
                }}}))
            return RunResult(0, stdout="Certipy find completed")
        if argv[0] == "nxc" and "--use-kcache" not in argv:
            self.calls.append(list(argv))
            return RunResult(0, stdout="SMB host [+] EXAMPLE\\operator "
                             + ("(Pwn3d!)" if self.baseline_admin else ""))
        result = super().run(argv, env=env, timeout=timeout, cwd=cwd)
        if argv[:2] == ["certipy-ad", "auth"]:
            return RunResult(0, stdout=result.stdout
                             + "[*] Using principal: 'operator@example.test'\n")
        return result


def test_esc13_requires_policy_and_proves_admin_delta(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC13", _ESC13Runner())
    result = ex.run_composable(ctx, finding)
    receipt = result.receipt
    assert result.complete and receipt["terminal_fact"]["ok"] is True
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert [s["name"] for s in receipt["steps"][:2]] == [
        "esc13_policy_preflight", "baseline_non_admin"]
    assert any(c[0] == "nxc" and "--use-kcache" in c for c in runner.calls)
    assert not list(tmp_path.glob("*.pfx")) and not list(tmp_path.glob("*.ccache"))
    # The PKINIT hash is visible to an opted-in operator, but it is the same
    # account without the certificate-linked group. It cannot authorize a hop.
    assert ex.revealed_secrets(ctx._last_artifact)
    assert result.capabilities == []
    assert ex.recovers_credentials is False


def test_esc13_missing_link_stops_without_request(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC13", _ESC13Runner(linked=False))
    receipt = ex.run(ctx, finding)
    assert receipt["complete"] is False
    assert "esc13_policy_link_unconfirmed" in receipt["errors"]
    assert not any(c[:2] == ["certipy-ad", "req"] for c in runner.calls)


def test_esc13_existing_admin_access_stops_without_request(tmp_path):
    ex, ctx, finding, runner = _setup(
        tmp_path, "ADCS-ESC13", _ESC13Runner(baseline_admin=True))
    receipt = ex.run(ctx, finding)
    assert receipt["complete"] is False
    assert "baseline_non_admin_unconfirmed" in receipt["errors"]
    assert not any(c[:2] == ["certipy-ad", "req"] for c in runner.calls)


def test_esc13_retain_saves_bearer_and_allows_later_ticket_scope(tmp_path):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC13", _ESC13Runner())
    ctx.config = replace(ctx.config, retain_access=True, output_dir=tmp_path)
    result = ex.run_composable(ctx, finding)
    receipt = result.receipt
    assert receipt["complete"] and receipt["mutation"]["retained"] is True
    assert receipt["mutation"]["rollback"]["verified"] is False
    assert ctx._pending_teardown is None
    assert ex.can_gain_identity(ctx)
    assert [cap.secret_type for cap in result.capabilities] == ["pfx", "ccache"]
    store = CredentialStore.from_config(ctx.config)
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert [(e["secret_type"], e["auth_usable"]) for e in store.list()] == [
        ("pfx", False), ("ccache", True)]
    with credential_scope(ctx.config, "operator@example.test") as (scoped, cred):
        assert cred["secret_type"] == "ccache"
        assert scoped.username == "operator"
        cache_path = os.environ.get("KRB5CCNAME")
        assert cache_path and Path(cache_path).is_file()
    assert not Path(cache_path).exists()
    assert "private-ticket-payload" not in json.dumps(receipt)


def test_esc13_retain_failure_still_cleans_up(tmp_path):
    ex, ctx, finding, _ = _setup(tmp_path, "ADCS-ESC13", _ESC13Runner())
    ctx.config = replace(ctx.config, retain_access=True, output_dir=tmp_path)
    # A successful request and auth is insufficient if access proof fails.
    ex._access_ok = lambda _result, _output: False
    receipt = ex.run(ctx, finding)
    assert receipt["complete"] is False
    assert receipt["mutation"].get("retained") is None
    assert receipt["mutation"]["rollback"]["verified"] is True
    assert not CredentialStore.from_config(ctx.config).list()
    assert not list(tmp_path.glob("*.pfx")) and not list(tmp_path.glob("*.ccache"))
