"""Bounded spray receipt, one-attempt ledger, and typed identity handoff."""
import json
import os
from pathlib import Path

from purplesploit.validation import states
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.cli import build_config, build_parser
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    CAP_PASSWORD, AuthorizedLabProvider, ExecutorContext, RunResult,
)
from purplesploit.validation.findings import NormalizedFinding
from purplesploit.validation.probes import PasswordSprayProbe
from purplesploit.validation.credential_store import CredentialStore


HOST = "dc.lab.example"
PASSWORD = "private candidate 293!"


class Confirmer:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = []

    def confirm(self, op, detail):
        self.calls.append((op, detail))
        return self.allowed


class Runner:
    def __init__(self, results=None):
        self.results = results or []
        self.calls = []

    def run(self, argv, **kwargs):
        # A real NetExec subprocess reads the private file while it exists.
        candidate = Path(argv[-1])
        self.calls.append((list(argv), kwargs, candidate.read_text()))
        if self.results:
            return self.results.pop(0)
        user = argv[argv.index("-u") + 1]
        return RunResult(0, stdout=f"SMB  {HOST}  445  DC  [+] LAB\\{user}:something\n")


def _private(path, content):
    path.write_text(content)
    os.chmod(path, 0o600)
    return path


def context(tmp_path, runner=None, confirmer=None, **kwargs):
    users = _private(tmp_path / "users", "alice\n")
    password = _private(tmp_path / "password", PASSWORD + "\n")
    options = dict(domain="lab.example", dc_ip=HOST, output_dir=tmp_path,
                   spray_users_file=users, spray_password_file=password,
                   allow_destructive=True)
    options.update(kwargs)
    config = ValidationConfig(**options)
    return ExecutorContext(config, runner or Runner(), AuthorizedLabProvider(True),
                           tmp_path, destructive_confirmer=confirmer or Confirmer())


def finding():
    return NormalizedFinding(source={}, finding_id="spray", host=HOST,
                             technique="PASSWORD-SPRAY", technique_class="credential_access",
                             entity={})


def test_fresh_auth_produces_private_chainable_password(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner)
    edge = get_executor("PASSWORD-SPRAY")
    assert edge.verified_recipe is True and edge.destructive is True
    result = edge.run_composable(ctx, finding())
    assert result.complete and result.receipt["terminal_fact"]["ok"]
    assert len(runner.calls) == 2
    assert runner.calls[0][0][-1] != runner.calls[1][0][-1]
    assert all(call[2] == PASSWORD + "\n" for call in runner.calls)
    assert all(not Path(call[0][-1]).exists() for call in runner.calls)
    assert len(result.capabilities) == 2
    assert result.capabilities[0].state == states.S_LOOTED_CREDS
    cred = result.capabilities[1]
    assert cred.state == states.cred_for("lab.example\\alice")
    assert cred.channel == CAP_PASSWORD and cred.value == PASSWORD and cred.auth_usable
    public = json.dumps(result.receipt) + json.dumps(ctx.config.redacted())
    assert PASSWORD not in public and str(ctx.config.spray_password_file) not in public
    assert str(ctx.config.spray_users_file) not in public
    assert result.receipt["mutation"]["applied"] is False


def test_canonical_selector_supplies_private_password_without_files(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner)
    store = CredentialStore(tmp_path / "canonical.json")
    store._save([{
        "principal": "alice", "domain": "lab.example", "is_machine": False,
        "secret_type": "password", "source_technique": "OPERATOR",
        "auth_usable": True, "auth_scope": "domain", "auth_host": "",
        "auth_service": "", "value": PASSWORD, "first_seen": "fixture",
    }])
    ctx.config._credential_store = store
    ctx.config.spray_users_file = None
    ctx.config.spray_password_file = None

    edge = get_executor("PASSWORD-SPRAY")
    specs = {item.name: item for item in edge.param_specs(ctx, finding())}
    assert specs["spray_credential"].kind == "credential_selector"
    result = edge.run_composable(
        ctx, finding(), overrides={"spray_credential": "alice@lab.example#password"})

    assert result.complete and len(runner.calls) == 2
    assert all(call[2] == PASSWORD + "\n" for call in runner.calls)
    assert PASSWORD not in json.dumps(result.receipt)


def test_ledger_prevents_second_attempt_after_rescan(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner)
    edge = get_executor("PASSWORD-SPRAY")
    assert edge.run(ctx, finding())["complete"]
    again = edge.run(ctx, finding())
    assert not again["complete"] and "no_confirmed_login" in again["errors"]
    assert len(runner.calls) == 2
    assert (tmp_path / ".password-spray-attempts.jsonl").stat().st_mode & 0o077 == 0


def test_failed_fresh_auth_is_not_a_credential(tmp_path):
    good = RunResult(0, stdout=f"SMB {HOST} 445 DC [+] LAB\\alice:ok")
    runner = Runner([good, RunResult(1, stdout="STATUS_LOGON_FAILURE")])
    result = get_executor("PASSWORD-SPRAY").run_composable(
        context(tmp_path, runner), finding())
    assert not result.complete and not result.capabilities
    assert "fresh_reauthentication_failed" in result.receipt["errors"]


def test_lockout_halts_and_never_produces_credential(tmp_path):
    runner = Runner([RunResult(0, stdout="STATUS_ACCOUNT_LOCKED_OUT")])
    ctx = context(tmp_path, runner)
    _private(ctx.config.spray_users_file, "alice\nbob\n")
    result = get_executor("PASSWORD-SPRAY").run_composable(ctx, finding())
    assert not result.complete and not result.capabilities
    assert "account_lockout_observed" in result.receipt["errors"]
    assert len(runner.calls) == 1


def test_second_account_can_succeed_after_one_failed_attempt(tmp_path, monkeypatch):
    monkeypatch.setattr("purplesploit.validation.executors.password_spray.time.sleep",
                        lambda seconds: None)
    failed = RunResult(0, stdout="STATUS_LOGON_FAILURE")
    good = RunResult(0, stdout=f"SMB {HOST} 445 DC [+] LAB\\bob:ok")
    runner = Runner([failed, good, good])
    ctx = context(tmp_path, runner)
    _private(ctx.config.spray_users_file, "alice\nbob\n")
    result = get_executor("PASSWORD-SPRAY").run_composable(ctx, finding())
    assert result.complete
    assert [step["ok"] for step in result.receipt["steps"]] == [False, True, True]
    assert result.capabilities[1].principal == "lab.example\\bob"
    assert len(runner.calls) == 3


def test_private_inputs_and_destructive_gate_fail_closed(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner, confirmer=Confirmer(False))
    denied = get_executor("PASSWORD-SPRAY").run(ctx, finding())
    assert "destructive_confirmation_denied" in denied["errors"] and not runner.calls
    ctx.config.spray_password_file.chmod(0o644)
    bad = get_executor("PASSWORD-SPRAY").run(ctx, finding())
    assert "invalid_private_spray_inputs" in bad["errors"] and not runner.calls
    assert PasswordSprayProbe().check(ctx, finding()).viable is False


def test_symlinked_candidate_is_rejected(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner)
    link = tmp_path / "linked-password"
    link.symlink_to(ctx.config.spray_password_file)
    ctx.config.spray_password_file = link
    receipt = get_executor("PASSWORD-SPRAY").run(ctx, finding())
    assert "invalid_private_spray_inputs" in receipt["errors"] and not runner.calls


def test_corrupt_ledger_fails_closed(tmp_path):
    runner = Runner()
    ctx = context(tmp_path, runner)
    ledger_path = tmp_path / ".password-spray-attempts.jsonl"
    _private(ledger_path, "not-json\n")
    receipt = get_executor("PASSWORD-SPRAY").run(ctx, finding())
    assert "attempt_ledger_invalid" in receipt["errors"] and not runner.calls


def test_operator_cli_binds_private_files_without_previewing_paths(tmp_path):
    users = _private(tmp_path / "users", "alice\n")
    password = _private(tmp_path / "password", PASSWORD + "\n")
    args = build_parser().parse_args([
        "run", "PASSWORD-SPRAY", "--domain", "lab.example", "--dc-ip", HOST,
        "--spray-users-file", str(users), "--spray-password-file", str(password),
    ])
    cfg = build_config(args)
    assert cfg.spray_users_file == users and cfg.spray_password_file == password
    assert str(users) not in json.dumps(cfg.redacted())
    assert str(password) not in json.dumps(cfg.redacted())
