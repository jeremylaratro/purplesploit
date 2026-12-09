"""OP-1b (30NOV2026): SubprocessRunner captures a MISSING TOOL BINARY (ENOENT on a
binary genuinely not on the execution PATH) as a non-secret RunResult.missing_tool,
and first_successful's all-absent sentinel + its executor consumers surface
missing_dependency:<tool> instead of a generic failure. (The certipy-ad command name
is correct on Kali; non-Kali hosts get it from scripts/install-ad-toolchain.sh -- no
in-code aliasing, which would risk running an unrelated same-named binary.)"""
import subprocess

import pytest

from purplesploit.validation.executors import base
from purplesploit.validation.executors.base import (
    CommandRunner, SubprocessRunner, RunResult, ToolAttempt, first_successful,
    missing_dependency_from_result,
)


# ---------------------------------------------------------------- ENOENT capture
def test_missing_binary_sets_missing_tool_basename(monkeypatch):
    monkeypatch.setattr(base.shutil, "which", lambda n, path=None: None)   # binary truly absent

    def fake_run(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "/opt/x/certipy-ad")
    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessRunner().run(["certipy-ad", "find"])
    assert res.missing_tool == "certipy-ad"                 # basename, non-secret
    assert missing_dependency_from_result(res) == "missing_dependency:certipy-ad"
    assert "/opt/x/certipy-ad" in (res.error or "")         # full path stays private


def test_missing_cwd_is_not_attributed_to_the_tool(monkeypatch):
    # The binary IS resolvable; the ENOENT came from a missing cwd -> NOT a missing tool.
    monkeypatch.setattr(base.shutil, "which", lambda n, path=None: "/usr/bin/true")

    def fake_run(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "/missing-cwd")
    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessRunner().run(["true"], cwd="/missing-cwd")
    assert res.missing_tool is None
    assert missing_dependency_from_result(res) is None


def test_missing_cwd_AND_missing_binary_is_not_attributed_to_the_tool(monkeypatch):
    # The chdir fails first (exc.filename == cwd); exec was never attempted, so even
    # though the binary is also absent this is NOT a missing_dependency.
    monkeypatch.setattr(base.shutil, "which", lambda n, path=None: None)

    def fake_run(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "/missing-cwd")
    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessRunner().run(["certipy-ad", "find"], cwd="/missing-cwd")
    assert res.missing_tool is None            # chdir-first, not a missing tool


def test_resolution_uses_get_exec_path_semantics(monkeypatch):
    # PATH unset in the exec env -> resolution must fall back to os.defpath via
    # os.get_exec_path, not silently use the parent process PATH.
    seen = {}
    monkeypatch.setattr(base.shutil, "which", lambda n, path=None: seen.setdefault("path", path) or None)

    def fake_run(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "certipy-ad")
    monkeypatch.setattr(subprocess, "run", fake_run)
    SubprocessRunner(base_env={}).run(["certipy-ad", "find"])   # no PATH key
    assert seen["path"] == base.os.defpath       # get_exec_path({}) -> [os.defpath]


def test_which_resolves_against_merged_env_path(monkeypatch):
    # Resolution must use the EXEC env's PATH, not the process PATH.
    seen = {}
    monkeypatch.setattr(base.shutil, "which", lambda n, path=None: seen.setdefault("path", path) or None)

    def fake_run(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", "nxc")
    monkeypatch.setattr(subprocess, "run", fake_run)
    SubprocessRunner(base_env={"PATH": "/custom/bin"}).run(["nxc", "smb"])
    assert seen["path"] == "/custom/bin"


def test_relative_path_entry_anchored_to_cwd(tmp_path, monkeypatch):
    # subprocess resolves a relative PATH entry against the CHILD cwd. A tool present
    # only in cwd (PATH=".") must therefore NOT be reported missing.
    (tmp_path / "mytool").write_text("#!/bin/sh\n")
    (tmp_path / "mytool").chmod(0o755)

    def fake_run(argv, **kw):
        raise FileNotFoundError(2, "No such file or directory", argv[0])
    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessRunner(base_env={"PATH": "."}).run(["mytool"], cwd=str(tmp_path))
    assert res.missing_tool is None            # found in cwd via the relative PATH entry

    # absent everywhere -> still named
    res2 = SubprocessRunner(base_env={"PATH": "."}).run(["ghosttool"], cwd=str(tmp_path))
    assert res2.missing_tool == "ghosttool"


def test_timeout_is_not_a_missing_tool(monkeypatch):
    monkeypatch.setattr(base.shutil, "which", lambda n, path=None: None)

    def fake_run(argv, **kw):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=1)
    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessRunner().run(["nxc", "smb"])
    assert res.missing_tool is None
    assert missing_dependency_from_result(res) is None


def test_timeout_normalizes_partial_byte_output(monkeypatch):
    def fake_run(argv, **kw):
        raise subprocess.TimeoutExpired(
            cmd=argv,
            timeout=1,
            output=b"\x1b[31mpartial stdout\x1b[0m",
            stderr=b"partial stderr\xff",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    res = SubprocessRunner().run(["nxc", "ldap"])

    assert res.timed_out is True
    assert res.stdout == "partial stdout"
    assert res.stderr == "partial stderr�"


def test_background_start_uses_same_argv_environment_and_cwd_seam(monkeypatch):
    sentinel = object()
    captured = {}

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured.update(kwargs)
        return sentinel

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    handle = SubprocessRunner(base_env={"PATH": "/tools", "DROP": "value"}).start(
        ["nxc", "smb", "192.0.2.10"],
        env={"KRB5CCNAME": "/run/private.ccache", "DROP": None},
        cwd="/run/output", stdin="stdin-sink", stdout="stdout-sink",
        stderr="stderr-sink",
    )

    assert handle is sentinel
    assert captured == {
        "argv": ["nxc", "smb", "192.0.2.10"],
        "shell": False,
        "stdin": "stdin-sink",
        "stdout": "stdout-sink",
        "stderr": "stderr-sink",
        "start_new_session": True,
        "cwd": "/run/output",
        "env": {"PATH": "/tools", "KRB5CCNAME": "/run/private.ccache"},
    }


def test_foreground_run_forwards_stdin_to_subprocess(monkeypatch):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = SubprocessRunner(base_env={"PATH": "/tools"}).run(
        ["nxc", "smb", "192.0.2.10"], cwd="/run/output",
        stdin=subprocess.DEVNULL,
    )

    assert result.returncode == 0
    assert captured["argv"] == ["nxc", "smb", "192.0.2.10"]
    assert captured["stdin"] is subprocess.DEVNULL
    assert captured["cwd"] == "/run/output"
    assert captured["env"] == {"PATH": "/tools"}


def test_foreground_only_runner_fails_closed_for_background_start():
    class ForegroundOnly(CommandRunner):
        def run(self, argv, **kwargs):
            return RunResult(0)

    with pytest.raises(NotImplementedError, match="background"):
        ForegroundOnly().start(["tool"])


def test_missing_dependency_from_result_variants():
    assert missing_dependency_from_result(RunResult(None, missing_tool="nxc")) == "missing_dependency:nxc"
    # Only the STRUCTURED field counts; a bare error-text marker is NOT enough
    # (it cannot distinguish a missing binary from a missing cwd).
    assert missing_dependency_from_result(
        RunResult(None, error="FileNotFoundError: No such file or directory: 'nxc'")
    ) is None
    assert missing_dependency_from_result(RunResult(0, stdout="ok")) is None


# ---------------------------------------------------------------- first_successful sentinel
class _AbsentRunner:
    def run(self, argv, **kw):
        return RunResult(returncode=None, error="FileNotFoundError", missing_tool=argv[0])


def test_first_successful_all_absent_names_the_first_tool():
    attempts = [ToolAttempt("a", ["certipy-ad", "find"], lambda r: False),
                ToolAttempt("b", ["nxc", "ldap"], lambda r: False)]
    att, res, ok = first_successful(_AbsentRunner(), attempts)
    assert ok is False
    assert missing_dependency_from_result(res) == "missing_dependency:certipy-ad"


class _MixedRunner:
    """First tool absent, second present-but-fails -> NOT an all-absent case."""
    def run(self, argv, **kw):
        if argv[0] == "certipy-ad":
            return RunResult(returncode=None, error="FileNotFoundError", missing_tool="certipy-ad")
        return RunResult(returncode=1, stdout="ran, no result")


def test_first_successful_present_tool_is_not_reported_missing():
    attempts = [ToolAttempt("a", ["certipy-ad", "x"], lambda r: False),
                ToolAttempt("b", ["bloodyad", "y"], lambda r: False)]
    att, res, ok = first_successful(_MixedRunner(), attempts)
    assert ok is False
    assert missing_dependency_from_result(res) is None       # a present tool ran -> honest negative
