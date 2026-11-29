"""Bounded WinRM file search, private results, and proof-gated handoff."""

from __future__ import annotations

import base64
import json
from unittest.mock import patch

import pytest

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.discovery import _missing_required
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider,
    Credential,
    ExecutorContext,
    NonInteractiveDestructiveConfirmer,
    RunResult,
)
from purplesploit.validation.executors.onhost_search import _parse_output, _search_command
from purplesploit.validation.inputs import InputError, finding_from_inputs
from purplesploit.validation.probes import get_probe


HOST = "192.0.2.10"
PATH = r"C:\Users\Public\private.env"
PASSWORD = "example-private-value"


def _file_line(nonce, path, body):
    p = base64.b64encode(path.encode()).decode()
    b = base64.b64encode(body).decode()
    return f"WINRM {HOST} {nonce}|F|{p}|{b}"


class Runner:
    def __init__(self, body, *, login=True, partial=False):
        self.body = body
        self.login = login
        self.partial = partial
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        self.calls.append(list(argv))
        if argv[1] == "winrm":
            nonce = "abcdef0123456789abcdef01"
            stdout = (
                _file_line(nonce, PATH, self.body)
                + "\n"
                + f"WINRM {HOST} {nonce}|D|3|1|"
                + ("true" if self.partial else "false")
                + "\n"
            )
            return RunResult(0, stdout=stdout)
        if argv[1] == "smb":
            return RunResult(
                0 if self.login else 1,
                stdout="SMB 192.0.2.10 [+] LAB\\jane"
                if self.login
                else "SMB 192.0.2.10 [-] LAB\\jane",
            )
        raise AssertionError(argv)


def _setup(tmp_path, runner):
    cfg = ValidationConfig(
        domain="lab.example",
        dc_ip=HOST,
        username="low",
        password="starting-private-value",
        allow_destructive=True,
    )
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)
    edge = get_executor("HOST-FILE-SEARCH")
    finding = finding_from_inputs(
        ctx, edge, target=HOST, params={"root": r"C:\Users\Public", "max_files": 3}
    )
    return edge, ctx, finding


def test_operator_binding_requires_explicit_root(tmp_path):
    edge, ctx, _ = _setup(tmp_path, Runner(b""))
    from purplesploit.validation.findings import NormalizedFinding

    unbound = NormalizedFinding(
        source={},
        finding_id="unbound",
        host=HOST,
        technique=edge.technique,
        technique_class=edge.technique_class,
        entity={},
    )
    assert "root" in _missing_required(ctx, edge, unbound)
    assert "root" not in _missing_required(ctx, edge, unbound, {"root": r"C:\Users\Public"})
    with pytest.raises(InputError, match="missing_required_params"):
        finding_from_inputs(ctx, edge, target=HOST)
    assert (
        get_probe("HOST-FILE-SEARCH")
        .check(
            ctx, finding_from_inputs(ctx, edge, target=HOST, params={"root": r"C:\Users\Public"})
        )
        .viable
    )
    assert edge.verified_recipe
    for root in (r"\\other-host\share", r"C:\Users\..\Windows", "relative"):
        with pytest.raises(InputError, match="invalid_parameter"):
            finding_from_inputs(ctx, edge, target=HOST, params={"root": root})


def test_remote_execution_requires_explicit_code_execution_gate(tmp_path):
    runner = Runner(b"USER=LAB\\jane\nPASS=private\n")
    edge, ctx, finding = _setup(tmp_path, runner)
    ctx.destructive_confirmer = NonInteractiveDestructiveConfirmer(False)
    result = edge.run_composable(ctx, finding)
    assert not result.complete and not runner.calls
    assert "destructive_gate_denied:host_file_search" in result.receipt["errors"]


def test_search_config_encodes_untrusted_root_and_parser_requires_nonce():
    root = r"C:\Temp\a'; Write-Output BAD; #'"
    cmd = _search_command(
        root,
        max_depth=1,
        max_entries=2,
        max_files=3,
        max_bytes=1024,
        max_total_bytes=2048,
        deadline=4,
        nonce="known",
    )
    assert root not in cmd and "Write-Output BAD" not in cmd
    fake = _file_line("wrong", PATH, b"password=private") + "\nwrong|D|1|1|false"
    assert _parse_output(fake, "known", 3, 1024, 2048) == ([], None)


def test_named_credential_produces_pivot_after_login_without_public_secret(tmp_path):
    body = f"USER=LAB\\jane\nPASS={PASSWORD}\n".encode()
    runner = Runner(body)
    edge, ctx, finding = _setup(tmp_path, runner)
    with patch(
        "purplesploit.validation.executors.onhost_search.secrets.token_hex",
        return_value="abcdef0123456789abcdef01",
    ):
        result = edge.run_composable(ctx, finding)
    assert result.complete
    creds = [c for c in result.capabilities if isinstance(c, Credential)]
    assert len(creds) == 1
    assert (creds[0].principal, creds[0].value, creds[0].auth_usable) == (
        r"LAB\jane",
        PASSWORD,
        True,
    )
    public = json.dumps(result.receipt)
    assert PASSWORD not in public and PATH not in public and "starting-private-value" not in public
    assert result.receipt["terminal_fact"]["authenticated_accounts"] == 1
    assert [s["name"] for s in result.receipt["steps"]] == ["read", "reauth"]
    assert runner.calls[-1][-2:] == ["-p", PASSWORD]


def test_location_only_password_does_not_create_identity(tmp_path):
    runner = Runner(b"password=just-a-value\n")
    edge, ctx, finding = _setup(tmp_path, runner)
    with patch(
        "purplesploit.validation.executors.onhost_search.secrets.token_hex",
        return_value="abcdef0123456789abcdef01",
    ):
        result = edge.run_composable(ctx, finding)
    assert not result.complete
    assert not any(isinstance(c, Credential) for c in result.capabilities)
    assert len(runner.calls) == 1
    assert "just-a-value" not in json.dumps(result.receipt)


def test_failed_login_cannot_pivot(tmp_path):
    runner = Runner(f"USER=LAB\\jane\nPASS={PASSWORD}\n".encode(), login=False)
    edge, ctx, finding = _setup(tmp_path, runner)
    with patch(
        "purplesploit.validation.executors.onhost_search.secrets.token_hex",
        return_value="abcdef0123456789abcdef01",
    ):
        result = edge.run_composable(ctx, finding)
    assert not result.complete
    assert not any(isinstance(c, Credential) for c in result.capabilities)
    assert PASSWORD not in json.dumps(result.receipt)


def test_partial_and_over_cap_output_is_recorded_without_overflow(tmp_path):
    runner = Runner(f"USER=LAB\\jane\nPASS={PASSWORD}\n".encode(), partial=True)
    edge, ctx, finding = _setup(tmp_path, runner)
    with patch(
        "purplesploit.validation.executors.onhost_search.secrets.token_hex",
        return_value="abcdef0123456789abcdef01",
    ):
        result = edge.run_composable(ctx, finding)
    assert result.receipt["terminal_fact"]["partial"] is True
    assert "search_partial" in result.receipt["errors"]
    assert (
        _parse_output(_file_line("n", PATH, b"x" * 12) + "\nn|D|1|1|false", "n", 1, 4, 16)[0] == []
    )
    assert (
        _parse_output(_file_line("n", PATH, b"x" * 8) + "\nn|D|1|1|false", "n", 1, 10, 4)[0] == []
    )
