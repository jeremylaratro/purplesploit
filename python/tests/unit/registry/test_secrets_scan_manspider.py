"""MANSPIDER is optional subprocess acquisition; the existing scan owns detection.

No installed MANSPIDER or network is needed: exercise a real console-script
stub on PATH as well as the injected command-runner seam.
"""
from __future__ import annotations

import ast
import dataclasses
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from purplesploit.registry import Runtime, build_registry
from purplesploit.registry.adapters import _secrets_scan_manspider as transport
from purplesploit.registry.adapters.secrets_scan import SecretsScanProvider
from purplesploit.validation.executors.base import RunResult


FILE_SECRET = "S3NTINEL-MANSPIDER-file-only-private"
TOOL_SECRET = "S3NTINEL-MANSPIDER-output-only-private"
AUTH_SECRET = "S3NTINEL-MANSPIDER-auth-only-private"
HASH_SECRET = "e7a41bb53f28ad901b379e4037d26ec0"
HOST = "files.lab.example"


def _prepared(tmp_path, *, runner=None, target=None, cred=None, authorizer=None):
    return build_registry(include_secrets_scan=True).prepare(
        "validation/SECRETS-SCAN",
        Runtime(command_runner=runner, output_dir=tmp_path / "registry-output",
                authorizer=authorizer),
        {"transport": "manspider", "target_host": HOST, **(target or {})},
        {"username": "labreader", "password": AUTH_SECRET, "domain": "LAB"}
        if cred is None else cred,
    )


def _public_blob(result):
    return "\n".join((json.dumps(result.to_dict(), default=str),
                      json.dumps(dataclasses.asdict(result), default=str),
                      str(vars(result))))


def _assert_boundary(result):
    blob = _public_blob(result)
    for secret in (FILE_SECRET, TOOL_SECRET, AUTH_SECRET, HASH_SECRET):
        assert secret not in blob, "secret in public serialization"
    for forbidden in (HOST, "argv", "stdout", "stderr", ".manspider", "secret.env",
                      "home_dir", "loot_dir", "-p", "-H"):
        assert forbidden not in blob
    assert set(result.public) <= {
        "capability_id", "transport", "status", "error_code", "loot_ref", "findings",
        "by_category", "hits", "files_scanned", "files_fetched", "bytes_fetched",
        "content_skipped", "entries", "partial", "unscanned",
    }
    detail = result.private or {}
    for key in ("loot_dir", "home_dir"):
        if detail.get(key):
            assert detail[key] not in blob


class FakeManspider:
    def __init__(self, *, produce=True, result=None, extra_files=None):
        self.produce = produce
        self.result = result if result is not None else RunResult(
            returncode=0, stdout=TOOL_SECRET, stderr=TOOL_SECRET)
        self.extra_files = extra_files or {}
        self.calls = []

    def run(self, argv, *, env=None, timeout=None, cwd=None):
        self.calls.append((argv, env, timeout, cwd))
        assert isinstance(argv, list) and argv[0] == "manspider"
        loot = Path(argv[argv.index("-l") + 1])
        home = Path(env["HOME"])
        assert loot != home and loot.parent == home.parent == Path(cwd)
        for directory in (loot, home, Path(cwd)):
            assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        logs = home / ".manspider"
        logs.mkdir()
        # Like the real tool: full argv (including credentials), plus raw output.
        (logs / "command.log").write_text(json.dumps(argv) + TOOL_SECRET)
        if self.produce:
            (loot / "secret.env").write_text("password=" + FILE_SECRET + "\n")
        for name, content in self.extra_files.items():
            (loot / name).write_text(content)
        return self.result


def test_real_subprocess_absent_binary_is_coded_inconclusive(tmp_path, monkeypatch):
    empty_path = tmp_path / "empty-path"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    result = _prepared(tmp_path).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "manspider_unavailable"
    _assert_boundary(result)


def test_real_console_script_downloads_and_logs_only_in_private_home(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable = bin_dir / "manspider"
    executable.write_text(f"""#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
home = pathlib.Path(os.environ['HOME'])
loot = pathlib.Path(args[args.index('-l') + 1])
assert pathlib.Path.cwd() == home.parent == loot.parent
assert '-n' not in args
logs = home / '.manspider'
logs.mkdir()
(logs / 'command.log').write_text(json.dumps(sys.argv) + {TOOL_SECRET!r})
(loot / 'secret.env').write_text('password=' + {FILE_SECRET!r} + '\\n')
print({TOOL_SECRET!r})
print({AUTH_SECRET!r}, file=sys.stderr)
""")
    executable.chmod(0o700)
    default_home = tmp_path / "operator-home"
    default_home.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("HOME", str(default_home))
    calls = []
    real_run = subprocess.run

    def observe(argv, **kwargs):
        calls.append((argv, kwargs))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", observe)
    result = _prepared(tmp_path).submit({"dc_ip": "192.0.2.10"})
    assert result.status == "complete"
    assert result.public["by_category"]["password_assignment"] >= 1
    assert all(lid.startswith("loc:") for lid in result.public["hits"])
    assert result.public["loot_ref"].startswith("loot:")
    _assert_boundary(result)
    private = result.private
    assert FILE_SECRET in repr(private["detail"]["reveals"])
    assert (Path(private["loot_dir"]) / "secret.env").read_text().strip() == "password=" + FILE_SECRET
    log = Path(private["home_dir"]) / ".manspider" / "command.log"
    assert AUTH_SECRET in log.read_text() and TOOL_SECRET in log.read_text()
    assert not (default_home / ".manspider").exists()
    assert os.environ["HOME"] == str(default_home)
    assert Path(private["loot_dir"]).parent.parent == tmp_path / "registry-output"
    for directory in (Path(private["loot_dir"]), Path(private["home_dir"]), log.parents[2]):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    argv, kwargs = calls[0]
    assert isinstance(argv, list) and not kwargs.get("shell", False)
    assert argv[0:2] == ["manspider", HOST]
    assert argv[argv.index("-dc-ip") + 1] == "192.0.2.10"


def test_existing_local_scan_is_reused_and_categories_agree(tmp_path, monkeypatch):
    roots = []
    local_jobs = []
    original = SecretsScanProvider._run_local

    def observe(self, root, session):
        roots.append(root)
        result = original(self, root, session)
        local_jobs.append(result)
        return result

    monkeypatch.setattr(SecretsScanProvider, "_run_local", observe)
    result = _prepared(tmp_path, runner=FakeManspider()).submit({})
    assert roots == [result.private["loot_dir"]]
    assert local_jobs[0].private is None
    assert FILE_SECRET in repr(result.private["detail"]["reveals"])
    local = build_registry(include_secrets_scan=True).prepare(
        "validation/SECRETS-SCAN", Runtime(),
        {"transport": "local_path", "root": roots[0]}).submit({})
    for key in ("by_category", "findings", "files_fetched", "bytes_fetched"):
        assert result.public[key] == local.public[key]
    _assert_boundary(result)


def test_stdout_leak_mutation_is_detected(tmp_path, monkeypatch):
    """A provider mutation leaking stdout must trip the same absence assertions."""
    runner = FakeManspider()
    original = transport._result

    def leaky(*args, **kwargs):
        result = original(*args, **kwargs)
        result.public["stdout"] = runner.result.stdout
        return result

    monkeypatch.setattr(transport, "_result", leaky)
    result = _prepared(tmp_path, runner=runner).submit({})
    with pytest.raises(AssertionError, match="secret in public serialization"):
        _assert_boundary(result)


def test_exit_zero_with_logs_but_no_downloads_is_inconclusive(tmp_path):
    result = _prepared(tmp_path, runner=FakeManspider(produce=False)).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "manspider_no_loot"
    assert result.public["files_scanned"] == result.public["findings"] == 0
    _assert_boundary(result)


def test_tool_output_is_never_consulted(tmp_path):
    class OpaqueOutput:
        returncode = 0
        error = None
        missing_tool = None
        timed_out = False

        @property
        def stdout(self):
            raise AssertionError("tool output must not be consulted")

        stderr = stdout
        argv_display = stdout

    result = _prepared(tmp_path, runner=FakeManspider(result=OpaqueOutput())).submit({})
    assert result.status == "complete"
    _assert_boundary(result)


def test_submitted_root_is_never_used_for_loot_or_home(tmp_path):
    untrusted_root = tmp_path / "operator-supplied-root"
    result = _prepared(tmp_path, runner=FakeManspider(),
                       target={"root": str(untrusted_root)}).submit({})
    assert result.status == "complete" and not untrusted_root.exists()
    assert str(untrusted_root) not in _public_blob(result)
    assert Path(result.private["loot_dir"]).parent.parent == tmp_path / "registry-output"


@pytest.mark.parametrize("run_result,code", [
    (RunResult(returncode=1, stdout=TOOL_SECRET), "manspider_failed"),
    (RunResult(returncode=0, timed_out=True, stderr=TOOL_SECRET), "manspider_timeout"),
    (RunResult(returncode=0, error=TOOL_SECRET), "manspider_failed"),
    (RunResult(returncode=None), "manspider_failed"),
])
@pytest.mark.parametrize("produce", [False, True])
def test_transport_failure_never_completes_but_preserves_downloaded_findings(
        tmp_path, run_result, code, produce):
    result = _prepared(tmp_path, runner=FakeManspider(
        produce=produce, result=run_result)).submit({})
    assert result.status == ("incomplete" if produce else "inconclusive")
    assert result.public["error_code"] == code
    assert bool(result.public["findings"]) is produce
    _assert_boundary(result)


@pytest.mark.parametrize("mode", ["missing_flag", "missing_exception", "exception"])
def test_runner_failures_are_guarded(tmp_path, mode):
    class BrokenRunner:
        def run(self, argv, **kwargs):
            if mode == "missing_flag":
                return RunResult(returncode=None, missing_tool=TOOL_SECRET, error=AUTH_SECRET)
            if mode == "missing_exception":
                raise FileNotFoundError(TOOL_SECRET)
            raise RuntimeError(AUTH_SECRET + TOOL_SECRET + repr(argv))

    result = _prepared(tmp_path, runner=BrokenRunner()).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == (
        "manspider_transport_error" if mode == "exception" else "manspider_unavailable")
    _assert_boundary(result)


@pytest.mark.parametrize("host", [None, "-u", "192.0.2.0/24", "192.0.2.1-3",
                                  "a,b", "a b", "a\nb", "1.2.3", "10.0.0.1-10.0.0.9"])
def test_shared_single_host_validation_precedes_runner(tmp_path, host):
    runner = FakeManspider()
    result = _prepared(tmp_path, runner=runner, target={"target_host": host}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "invalid_target_host"
    assert not runner.calls
    _assert_boundary(result)


@pytest.mark.parametrize("host", ["192.0.2.5", "2001:db8::5", HOST])
def test_single_host_and_bounded_flags(tmp_path, host):
    runner = FakeManspider()
    result = _prepared(tmp_path, runner=runner, target={"target_host": host}).submit({
        "max_file_bytes": 10**15, "max_depth": 10**15, "threads": 10**15,
    })
    assert result.status == "complete"
    argv, _, timeout, _ = runner.calls[0]
    assert argv[:2] == ["manspider", host]
    assert argv[argv.index("-s") + 1] == "10000000"
    assert argv[argv.index("-m") + 1] == "64"
    assert argv[argv.index("-t") + 1] == "16"
    assert timeout == 60 and "-n" not in argv


def test_hash_auth_dc_prebinding_and_secret_schema_defaults(tmp_path):
    runner = FakeManspider()
    prepared = _prepared(tmp_path, runner=runner, cred={
        "username": "bob", "password": AUTH_SECRET, "nt_hash": HASH_SECRET,
        "domain": "LAB", "dc_ip": "192.0.2.7",
    })
    schema_blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults())
    assert AUTH_SECRET not in schema_blob and HASH_SECRET not in schema_blob
    result = prepared.submit({"threads": -99, "max_depth": -20, "max_file_bytes": 12})
    assert result.status == "incomplete"  # planted file exceeds this scan's byte cap
    argv = runner.calls[0][0]
    assert argv[argv.index("-H") + 1] == HASH_SECRET and "-p" not in argv
    assert argv[argv.index("-dc-ip") + 1] == "192.0.2.7"
    assert argv[argv.index("-t") + 1] == argv[argv.index("-m") + 1] == "1"
    assert result.public["unscanned"] == 1
    _assert_boundary(result)


@pytest.mark.parametrize("cred,inputs,code", [
    ({}, {}, "missing_manspider_auth"),
    ({"username": "bob"}, {}, "missing_manspider_auth"),
    ({"username": "-u", "password": AUTH_SECRET}, {}, "invalid_username"),
    ({"username": "bob", "password": "-n"}, {}, "invalid_manspider_auth"),
    ({"username": "bob", "password": AUTH_SECRET, "domain": "-n"}, {}, "invalid_manspider_auth"),
    ({"username": "bob", "password": "nul\0value"}, {}, "invalid_manspider_auth"),
    ({"username": "bob", "password": AUTH_SECRET}, {"dc_ip": "-n"}, "invalid_dc_ip"),
    ({"username": "bob", "password": AUTH_SECRET}, {"dc_ip": "dc.lab"}, "invalid_dc_ip"),
])
def test_invalid_auth_or_dc_never_runs(tmp_path, cred, inputs, code):
    runner = FakeManspider()
    result = _prepared(tmp_path, runner=runner, cred=cred).submit(inputs)
    assert result.status == "inconclusive" and result.public["error_code"] == code
    assert not runner.calls
    _assert_boundary(result)


def test_gate_denial_and_authorizer_exception_never_run(tmp_path):
    for fail in (False, True):
        class Gate:
            def authorize(self, *args):
                if fail:
                    raise RuntimeError(AUTH_SECRET)
                return "denied"

        runner = FakeManspider()
        result = _prepared(tmp_path, runner=runner, authorizer=Gate()).submit({})
        assert result.status == ("inconclusive" if fail else "incomplete")
        assert result.public["error_code"] == ("authorizer_error" if fail else "gate_denied")
        assert not runner.calls
        _assert_boundary(result)


def test_isolation_failure_never_runs_and_does_not_fallback(tmp_path, monkeypatch):
    runner = FakeManspider()

    def fail(*args, **kwargs):
        raise OSError(TOOL_SECRET)

    monkeypatch.setattr(transport.tempfile, "mkdtemp", fail)
    result = _prepared(tmp_path, runner=runner).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "manspider_isolation_error"
    assert not runner.calls
    _assert_boundary(result)


def test_missing_registry_output_directory_never_runs(tmp_path):
    runner = FakeManspider()
    result = SecretsScanProvider().prepare(
        Runtime(command_runner=runner), {"transport": "manspider", "target_host": HOST},
        {"username": "bob", "password": AUTH_SECRET}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "manspider_isolation_error"
    assert not runner.calls


def test_symlink_output_directory_fails_closed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "registry-output").symlink_to(outside, target_is_directory=True)
    runner = FakeManspider()
    result = _prepared(tmp_path, runner=runner).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "manspider_isolation_error"
    assert not runner.calls and not list(outside.iterdir())


def test_local_scan_exception_is_guarded(tmp_path, monkeypatch):
    def fail(*args):
        raise OSError(FILE_SECRET + TOOL_SECRET)

    monkeypatch.setattr(SecretsScanProvider, "_run_local", fail)
    result = _prepared(tmp_path, runner=FakeManspider()).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "manspider_scan_error"
    _assert_boundary(result)


def test_local_scan_budget_failure_is_incomplete(tmp_path):
    runner = FakeManspider(extra_files={"another-secret.env": "password=" + FILE_SECRET})
    result = _prepared(tmp_path, runner=runner).submit({"max_files": 1})
    assert result.status == "incomplete" and result.public["unscanned"] == 1
    assert result.public["files_fetched"] == 1
    _assert_boundary(result)


def test_each_run_has_independent_private_loot_and_home(tmp_path):
    first = _prepared(tmp_path, runner=FakeManspider()).submit({})
    second = _prepared(tmp_path, runner=FakeManspider(produce=False)).submit({})
    assert first.public["loot_ref"] != second.public["loot_ref"]
    assert first.private["loot_dir"] != second.private["loot_dir"]
    assert first.private["home_dir"] != second.private["home_dir"]
    assert second.status == "inconclusive"  # old loot cannot satisfy a new run


def test_optional_extra_and_no_agpl_import():
    python_root = Path(__file__).resolve().parents[3]
    text = (python_root / "pyproject.toml").read_text()
    optional = text.split("[project.optional-dependencies]", 1)[1].split("[project.scripts]", 1)[0]
    assert 'manspider = ["man-spider"]' in optional
    assert '"man-spider"' not in text.split("[project.optional-dependencies]", 1)[0]
    for module in (transport, sys.modules[SecretsScanProvider.__module__]):
        tree = ast.parse(Path(module.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not any(n.name.startswith("man_spider") for n in node.names)
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("man_spider")
