"""The SMB cleanup adapter keeps credentials private and rejects command injection."""
from pathlib import Path

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, CommandRunner, ExecutorContext, RunResult,
)
from purplesploit.validation.executors.gpo_smb import smb_operation, smb_state


class InspectRunner(CommandRunner):
    def __init__(self, result=None):
        self.result = result or RunResult(0, stdout="listed")
        self.calls = []
        self.auth = ""
        self.mode = 0
        self.auth_path = None

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append(argv)
        self.auth_path = Path(argv[argv.index("-A") + 1])
        self.mode = self.auth_path.stat().st_mode & 0o777
        self.auth = self.auth_path.read_text()
        return self.result


def context(tmp_path, runner, **auth):
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.1",
                           username="operator", **auth)
    return ExecutorContext(cfg, runner, AuthorizedLabProvider(True), tmp_path)


def test_smb_auth_file_is_private_and_removed(tmp_path):
    runner = InspectRunner()
    ctx = context(tmp_path, runner, password="private-password")
    result = smb_operation(ctx, "192.0.2.1", "SYSVOL", "ls", "example.test\\Policies")
    assert result.returncode == 0
    assert runner.mode == 0o600
    assert "password=private-password" in runner.auth
    assert not runner.auth_path.exists()
    assert "private-password" not in repr(runner.calls)


def test_smb_hash_is_normalized_and_used_as_hash(tmp_path):
    runner = InspectRunner()
    ctx = context(tmp_path, runner, nt_hash="0" * 32 + ":" + "a" * 32)
    smb_operation(ctx, "dc.example.test", "SYSVOL", "ls", "example.test\\Policies")
    assert "password=" + "a" * 32 in runner.auth
    assert "--pw-nt-hash" in runner.calls[0]
    assert "0" * 32 not in runner.auth


def test_smb_rejects_metacharacters_and_parent_traversal(tmp_path):
    runner = InspectRunner()
    ctx = context(tmp_path, runner, password="private-password")
    for relative in ("a; del b", "a\\..\\b", "a/b", "a\nb"):
        assert smb_operation(ctx, "dc.example.test", "SYSVOL", "del", relative).error
    assert runner.calls == []


def test_smb_absence_requires_specific_missing_status(tmp_path):
    runner = InspectRunner(RunResult(1, stderr="NT_STATUS_ACCESS_DENIED"))
    ctx = context(tmp_path, runner, password="private-password")
    assert smb_state(ctx, "dc.example.test", "SYSVOL", "example.test\\Policies") is None
    runner.result = RunResult(1, stderr="NT_STATUS_OBJECT_NAME_NOT_FOUND")
    assert smb_state(ctx, "dc.example.test", "SYSVOL", "example.test\\Policies") is False
