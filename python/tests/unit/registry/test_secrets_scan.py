"""SECRETS-SCAN -- one secret-safe redaction/detection layer shared by three
bounded file-access transports (local path / winrm / ssh).

Covers:
  * each transport scans a fixture carrying a planted sentinel and yields a
    CODED finding (category + opaque loc id + count); the sentinel is proven
    ABSENT from the public envelope and present only privately;
  * the SAME loot_rules categories fire identically across all three
    transports for identical content;
  * an nxc banner line (no nonce) carrying a password sentinel is ignored,
    same nonce-framing discipline as aranum/onhost_search;
  * every transport fails CLOSED (coded ``inconclusive``/``incomplete``,
    never a crash, never a false ``complete``) on an unreachable target,
    a missing tool, missing auth, or a timeout;
  * the gate (when an authorizer denies) never calls the runner;
  * a clean fixture yields zero findings (low false-positive rate);
  * a mutation proof that the absence assertions are non-vacuous;
  * the real ssh bash wrapper, run under real bash, respects its bounds
    (byte cap, max_files, deadline, symlink containment) and round-trips
    through ``parse_records``;
  * registry wiring (opt-in ``include_secrets_scan``) and schema hygiene
    (bad transport / missing root rejected, secret defaults suppressed).

Round-1 review of PR #341 (2 BLOCKER + 5 HIGH) -- one proving group each:
  * BLOCKER-1  nxc runs under a private per-run NXC_PATH (nothing lands in the
               operator's nxc log), fail-closed if that cannot be created;
  * BLOCKER-2  ssh ``root`` / host / username injection is rejected BEFORE any
               command runs (``-delete``/``-exec``/relative/metacharacters);
  * HIGH-1     regular-file -> symlink swap between ``find`` and the read ships
               nothing (``find -P`` + nofollow read + re-verify);
  * HIGH-2     a nonexistent/unreadable root is ``inconclusive``; a traversal
               error / dropped record is ``incomplete`` (never ``complete``);
  * HIGH-3     local total-byte / file budgets are enforced and a skipped
               candidate makes the scan ``incomplete`` with honest coverage;
  * HIGH-4     jwt (and every other content pattern + the shared loot_secrets
               regexes) is linear on adversarial input;
  * HIGH-5     the remote prefilter IS the rule pack: a tree holding ONLY a
               kube config / tfstate / htpasswd / ... still fires its rule.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from purplesploit.registry import build_registry, CapabilityRegistry, Runtime
from purplesploit.registry.spec import InputValidationError
from purplesploit.registry.adapters import _secrets_scan_common as common_mod
from purplesploit.registry.adapters import _secrets_scan_ssh as ssh_mod
from purplesploit.registry.adapters import secrets_scan as scan_mod
from purplesploit.registry.adapters.secrets_scan import SecretsScanProvider
from purplesploit.validation.executors import _reveal_common, loot_rules, onhost_search
from purplesploit.validation.executors.base import CommandRunner, RunResult, SecretReveal

from ._helpers import make_framework

# ------------------------------------------------------------------ sentinels
SENTINEL_LOCAL = "S3NTINEL-LOCAL-ev1dence-LEAKME"
SENTINEL_WINRM = "S3NTINEL-WINRM-ev1dence-LEAKME"
SENTINEL_SSH = "S3NTINEL-SSH-ev1dence-LEAKME"
NXC_BANNER_PW = "SUP3r-nxc-ssh-auth-LEAKME"
TOCTOU_SECRET = "T0CT0U-target-contents-LEAKME"


def _public_blob(result) -> str:
    return "\n".join([
        json.dumps(result.to_dict(), default=str),
        json.dumps(result.public, default=str),
        json.dumps(dataclasses.asdict(result), default=str),
        str(vars(result)),
    ])


def _reg() -> CapabilityRegistry:
    return build_registry(include_secrets_scan=True)


def _prepare(reg, runner=None, authorizer=None, target=None, cred=None, output_dir=None):
    rt = Runtime(command_runner=runner, authorizer=authorizer, output_dir=output_dir)
    return reg.prepare("validation/SECRETS-SCAN", rt, target or {}, cred)


_CRED = {"username": "bob", "password": "pw"}


def _root_for(transport: str) -> str:
    """A syntactically valid root for each remote transport."""
    return r"C:\loot" if transport == "winrm" else "/x"


# ================================================================== fake transports
class _FakeNxc(CommandRunner):
    """Common fake for the two nxc transports. Records every call and the env it
    was given, and (optionally) behaves like nxc's persistent log: it writes the
    whole stdout under ``$NXC_PATH`` -- or, with no NXC_PATH, under its DEFAULT
    home (the operator's ``~/.nxc``) -- so a test can prove WHERE it landed."""

    def __init__(self, rows, *, done=None, missing_tool=None, timed_out=False,
                no_done=False, banner="", nxc_default_home=None):
        self.rows = rows
        self.done = dict(done or {})
        self.missing_tool = missing_tool
        self.timed_out = timed_out
        self.no_done = no_done
        self.banner = banner
        self.nxc_default_home = nxc_default_home
        self.calls: list[list[str]] = []
        self.envs: list[dict] = []
        self.nxc_dir_private_at_run: list[bool] = []

    def _nonce(self, argv) -> str:
        raise NotImplementedError

    def _done(self) -> dict:
        raise NotImplementedError

    def _done_line(self, nonce: str, d: dict) -> str:
        raise NotImplementedError

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None) -> RunResult:
        self.calls.append(list(argv))
        self.envs.append(dict(env or {}))
        nxc_path = (env or {}).get("NXC_PATH")
        self.nxc_dir_private_at_run.append(
            bool(nxc_path) and os.path.isdir(nxc_path)
            and (os.stat(nxc_path).st_mode & 0o777) == 0o700)
        if self.missing_tool:
            return RunResult(returncode=None, error="nxc: not found",
                             missing_tool=self.missing_tool)
        nonce = self._nonce(argv)
        lines = [self.banner] if self.banner else []
        for path, data in self.rows:
            p64 = base64.b64encode(path.encode()).decode()
            d64 = base64.b64encode(data).decode()
            lines.append(f"{nonce}|F|{p64}|{d64}")
        if not self.no_done:
            lines.append(self._done_line(nonce, {**self._done(), **self.done}))
        stdout = "\n".join(lines) + "\n"
        if self.nxc_default_home is not None:
            home = Path(nxc_path or self.nxc_default_home)
            (home / "logs").mkdir(parents=True, exist_ok=True)
            (home / "logs" / "nxc.log").write_text(stdout)
        return RunResult(returncode=0, stdout=stdout, timed_out=self.timed_out)


class FakeWinrmRunner(_FakeNxc):
    """Simulates the WinRM host: reads the nonce out of the embedded base64 JSON
    config and returns nonce-framed F/D records, exactly like onhost_search's
    real PowerShell wrapper would."""

    def _done(self):
        return {"entries": len(self.rows) + 1, "files": len(self.rows), "partial": False}

    def _nonce(self, argv):
        m = re.search(r"FromBase64String\('([^']+)'\)", argv[-1])
        assert m, "winrm command must embed the base64 settings blob"
        return json.loads(base64.b64decode(m.group(1)).decode())["nonce"]

    def config(self) -> dict:
        m = re.search(r"FromBase64String\('([^']+)'\)", self.calls[-1][-1])
        return json.loads(base64.b64decode(m.group(1)).decode())

    def _done_line(self, nonce, d):
        return f"{nonce}|D|{d['entries']}|{d['files']}|{'true' if d['partial'] else 'false'}"


class FakeSshRunner(_FakeNxc):
    """Simulates the ssh host: decodes the base64-shipped bash wrapper to pull
    the nonce, then returns nonce-framed F/D records plus (optionally) an nxc
    banner line with no nonce, carrying a password sentinel."""

    def _done(self):
        return {"entries": len(self.rows) + 1, "files": len(self.rows), "partial": False,
                "root_ok": True, "rules_ok": True, "find_rc": 0}

    @staticmethod
    def _wrapper(command: str) -> str:
        b64 = command.split("echo ", 1)[1].split(" |", 1)[0]
        return base64.b64decode(b64).decode()

    def _nonce(self, argv):
        m = re.search(r"^N=(\S+)", self._wrapper(argv[-1]), re.M)
        assert m, "ssh wrapper must carry the nonce"
        return m.group(1)

    def _done_line(self, nonce, d):
        return (f"{nonce}|D|{d['entries']}|{d['files']}|{'true' if d['partial'] else 'false'}|"
                f"{int(d['root_ok'])}|{int(d['rules_ok'])}|{d['find_rc']}")


def _fake_for(transport, rows, **kw):
    return (FakeWinrmRunner if transport == "winrm" else FakeSshRunner)(rows, **kw)


class LocalBashSshRunner(CommandRunner):
    """Plays the remote ssh host on THIS machine: runs the shipped command under
    REAL bash (``cwd`` is a throwaway dir, so a command that escaped validation
    could not touch the repo). ``path_prefix`` lets a test shim a utility."""

    def __init__(self, cwd, path_prefix=None):
        self.cwd = str(cwd)
        self.path_prefix = path_prefix
        self.calls: list[list[str]] = []
        self.envs: list[dict] = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None) -> RunResult:
        self.calls.append(list(argv))
        self.envs.append(dict(env or {}))
        benv = dict(os.environ)
        if self.path_prefix:
            benv["PATH"] = self.path_prefix + os.pathsep + benv["PATH"]
        proc = subprocess.run(["bash", "-c", argv[-1]], capture_output=True, text=True,
                              timeout=60, env=benv, cwd=self.cwd)
        return RunResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _secret_fixture_row(sentinel: str) -> tuple[str, bytes]:
    """A planted-secret file whose NAME and CONTENT both score (suggestive_name
    filename rule + password_assignment content rule) -- the same shape used
    for every transport, so the categories are directly comparable."""
    return ("sub/secrets.ini", f"password={sentinel}\n".encode())


# ================================================================== local_path
def test_local_path_fixture_yields_coded_finding(tmp_path):
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "secrets.ini").write_text(f"password={SENTINEL_LOCAL}\n")
    (root / "normal.txt").write_text("just some normal text\n")

    reg = _reg()
    prepared = _prepare(reg, target={"transport": "local_path", "root": str(root)})
    result = prepared.submit({})

    assert result.status == "complete"
    pub = result.public
    assert pub["transport"] == "local_path"
    assert pub["findings"] == 2
    assert pub["by_category"] == {"suggestive_name": 1, "password_assignment": 1}
    assert pub["hits"] and pub["hits"][0].startswith("loc:")
    assert pub["files_scanned"] == 2 and pub["files_fetched"] == 1
    assert pub["unscanned"] == 0
    assert pub["bytes_fetched"] == len(f"password={SENTINEL_LOCAL}\n")


def test_local_path_secret_absent_from_public_present_in_private(tmp_path):
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "secrets.ini").write_text(f"password={SENTINEL_LOCAL}\n")

    reg = _reg()
    prepared = _prepare(reg, target={"transport": "local_path", "root": str(root)})
    result = prepared.submit({})

    assert SENTINEL_LOCAL not in _public_blob(result)
    priv_blob = json.dumps(result.private, default=str)
    assert SENTINEL_LOCAL in priv_blob
    # the raw path never reaches public either
    assert str(root / "sub" / "secrets.ini") not in _public_blob(result)


# ================================================================== winrm
def test_winrm_fixture_yields_coded_finding_secret_absent_from_public():
    path, data = _secret_fixture_row(SENTINEL_WINRM)
    runner = FakeWinrmRunner([(path, data)])
    reg = _reg()
    prepared = _prepare(reg, runner=runner,
                        target={"transport": "winrm", "root": r"C:\loot",
                                "target_host": "dc01"},
                        cred={"username": "bob", "password": "nxc-local-pw"})
    result = prepared.submit({})

    assert result.status == "complete"
    assert result.public["transport"] == "winrm"
    assert result.public["by_category"] == {"suggestive_name": 1, "password_assignment": 1}
    assert SENTINEL_WINRM not in _public_blob(result)
    assert SENTINEL_WINRM in json.dumps(result.private, default=str)


def test_winrm_uses_onhost_search_wire_format():
    """winrm reuses onhost_search's bounded PowerShell reader (same traversal,
    limits and nonce framing); only the name prefilter segment is swapped."""
    path, data = _secret_fixture_row(SENTINEL_WINRM)
    runner = FakeWinrmRunner([(path, data)])
    reg = _reg()
    prepared = _prepare(reg, runner=runner,
                        target={"transport": "winrm", "root": r"C:\loot",
                                "target_host": "dc01"},
                        cred={"username": "bob", "password": "pw"})
    prepared.submit({})
    assert len(runner.calls) == 1
    command = runner.calls[0][-1]
    assert "FromBase64String" in command   # onhost_search._SEARCH_PS marker
    assert "EnumerateFileSystemEntries" in command and "ReparsePoint" in command


# ================================================================== ssh
def test_ssh_fixture_yields_coded_finding_secret_absent_from_public():
    path, data = _secret_fixture_row(SENTINEL_SSH)
    runner = FakeSshRunner([(path, data)])
    reg = _reg()
    prepared = _prepare(reg, runner=runner,
                        target={"transport": "ssh", "root": "/home/bob",
                                "target_host": "web01"},
                        cred={"username": "bob", "password": "nxc-local-pw"})
    result = prepared.submit({})

    assert result.status == "complete"
    assert result.public["transport"] == "ssh"
    assert result.public["by_category"] == {"suggestive_name": 1, "password_assignment": 1}
    assert SENTINEL_SSH not in _public_blob(result)
    assert SENTINEL_SSH in json.dumps(result.private, default=str)


def test_ssh_nxc_banner_without_nonce_is_ignored():
    """nxc's own [+] auth line (carrying the password) lacks the nonce and is
    never parsed as a record -- same discipline as aranum's #3."""
    path, data = _secret_fixture_row(SENTINEL_SSH)
    banner = f"SSH   10.0.0.5  22  web01  [+] bob:{NXC_BANNER_PW} (Pwn3d!)"
    runner = FakeSshRunner([(path, data)], banner=banner)
    reg = _reg()
    prepared = _prepare(reg, runner=runner,
                        target={"transport": "ssh", "root": "/home/bob",
                                "target_host": "web01"},
                        cred={"username": "bob", "password": NXC_BANNER_PW})
    result = prepared.submit({})

    assert result.status == "complete"
    assert result.public["files_scanned"] == 1    # the banner line never became a row
    assert NXC_BANNER_PW not in _public_blob(result)


# ================================================================== same rules
def test_same_rule_categories_across_all_three_transports(tmp_path):
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "secrets.ini").write_text(f"password={SENTINEL_LOCAL}\n")

    reg = _reg()
    local_result = _prepare(
        reg, target={"transport": "local_path", "root": str(root)}).submit({})

    winrm_path, winrm_data = _secret_fixture_row(SENTINEL_WINRM)
    winrm_result = _prepare(
        reg, runner=FakeWinrmRunner([(winrm_path, winrm_data)]),
        target={"transport": "winrm", "root": r"C:\loot", "target_host": "dc01"},
        cred={"username": "bob", "password": "pw"}).submit({})

    ssh_path, ssh_data = _secret_fixture_row(SENTINEL_SSH)
    ssh_result = _prepare(
        reg, runner=FakeSshRunner([(ssh_path, ssh_data)]),
        target={"transport": "ssh", "root": "/home/bob", "target_host": "web01"},
        cred={"username": "bob", "password": "pw"}).submit({})

    assert (local_result.public["by_category"]
           == winrm_result.public["by_category"]
           == ssh_result.public["by_category"]
           == {"suggestive_name": 1, "password_assignment": 1})
    assert loot_rules.all_categories()   # the shared pack is non-empty


# ================================================================== clean fixture
def test_clean_fixture_yields_zero_findings(tmp_path):
    """Low false-positive rate: ordinary, non-secret files produce no hits."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "readme.txt").write_text("Project notes: build, deploy, test cycles.\n")
    (root / "app.log").write_text("2026-12-03 info: service started on port 8080\n")
    (root / "data.json").write_text(json.dumps({"id": 1, "name": "widget"}))

    reg = _reg()
    result = _prepare(reg, target={"transport": "local_path", "root": str(root)}).submit({})
    assert result.status == "complete"
    assert result.public["findings"] == 0
    assert result.public["by_category"] == {}


# ================================================================== mutation proof
def test_absence_gate_catches_a_leaky_mutation(tmp_path):
    """Non-vacuous proof: the REAL envelope never carries the sentinel, but a
    hypothetical projection that serialized the private detail (what a leaky
    mutation of ``_envelope``/``ScanSession.public_summary`` would do) DOES --
    proving the absence assertions above actually discriminate."""
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "secrets.ini").write_text(f"password={SENTINEL_LOCAL}\n")

    reg = _reg()
    result = _prepare(reg, target={"transport": "local_path", "root": str(root)}).submit({})

    # (1) the real, unmutated gate: the sentinel never reaches the public envelope.
    assert SENTINEL_LOCAL not in _public_blob(result)

    # (2) the leaky-mutation counterfactual: serializing the PRIVATE detail
    # (locations + raw SecretReveal values) the way a broken ``_envelope`` might
    # if it forgot to call ``session.public_summary()`` DOES leak it.
    priv = result.private["detail"]
    leaky_projection = {
        "locations": priv["locations"],
        "reveals": [dataclasses.asdict(r) for r in priv["reveals"]],
    }
    assert SENTINEL_LOCAL in json.dumps(leaky_projection, default=str)


# ================================================================== fail-closed
def test_local_path_bad_root_is_inconclusive(tmp_path):
    reg = _reg()
    result = _prepare(reg, target={"transport": "local_path",
                                   "root": str(tmp_path / "does-not-exist")}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "local_open_error"


def test_winrm_unreachable_no_done_marker_is_inconclusive():
    runner = FakeWinrmRunner([], no_done=True)
    reg = _reg()
    result = _prepare(reg, runner=runner,
                      target={"transport": "winrm", "root": r"C:\loot",
                              "target_host": "dc01"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "winrm_unreachable"


def test_ssh_unreachable_no_done_marker_is_inconclusive():
    runner = FakeSshRunner([], no_done=True)
    reg = _reg()
    result = _prepare(reg, runner=runner,
                      target={"transport": "ssh", "root": "/x",
                              "target_host": "web01"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "ssh_unreachable"


@pytest.mark.parametrize("transport,fake_cls", [("winrm", FakeWinrmRunner),
                                                ("ssh", FakeSshRunner)])
def test_missing_dependency_nxc_is_inconclusive(transport, fake_cls):
    runner = fake_cls([], missing_tool="nxc")
    reg = _reg()
    result = _prepare(reg, runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "missing_dependency:nxc"


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
def test_no_command_runner_is_inconclusive(transport):
    reg = _reg()
    result = _prepare(reg, runner=None,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "no_command_runner"


@pytest.mark.parametrize("transport,code", [("winrm", "missing_winrm_auth"),
                                            ("ssh", "missing_ssh_auth")])
def test_missing_auth_is_inconclusive(transport, code):
    reg = _reg()
    runner = FakeWinrmRunner([]) if transport == "winrm" else FakeSshRunner([])
    result = _prepare(reg, runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"},
                      cred=None).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == code
    assert runner.calls == []    # fail-closed before any transport attempt


@pytest.mark.parametrize("transport,fake_cls", [("winrm", FakeWinrmRunner),
                                                ("ssh", FakeSshRunner)])
def test_timed_out_is_incomplete(transport, fake_cls):
    path, data = ("sub/secrets.ini", b"password=whatever\n")
    runner = fake_cls([(path, data)], timed_out=True,
                      done={"entries": 1, "files": 1, "partial": False})
    reg = _reg()
    result = _prepare(reg, runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "incomplete"
    assert result.public["partial"] is True


@pytest.mark.parametrize("transport,fake_cls", [("winrm", FakeWinrmRunner),
                                                ("ssh", FakeSshRunner)])
def test_remote_partial_is_incomplete(transport, fake_cls):
    path, data = ("sub/secrets.ini", b"password=whatever\n")
    runner = fake_cls([(path, data)], done={"entries": 5000, "files": 1, "partial": True})
    reg = _reg()
    result = _prepare(reg, runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "incomplete"
    assert result.public["partial"] is True
    # findings still surfaced (forgiving: never lose a hit despite partial)
    assert result.public["findings"] >= 1


# ================================================================== gating
def test_gate_denied_runner_not_called():
    class DenyAll:
        def authorize(self, op, detail):
            return "denied"

    runner = FakeSshRunner([])
    reg = _reg()
    result = _prepare(reg, runner=runner, authorizer=DenyAll(),
                      target={"transport": "ssh", "root": "/x", "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "incomplete"
    assert result.public["error_code"] == "gate_denied"
    assert runner.calls == []


def test_gate_approved_runner_is_called():
    class ApproveAll:
        def authorize(self, op, detail):
            return "approved"

    path, data = _secret_fixture_row(SENTINEL_SSH)
    runner = FakeSshRunner([(path, data)])
    reg = _reg()
    result = _prepare(reg, runner=runner, authorizer=ApproveAll(),
                      target={"transport": "ssh", "root": "/x", "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "complete"
    assert runner.calls


# ================================================================== schema hygiene
def test_bad_transport_rejected_by_schema(tmp_path):
    reg = _reg()
    prepared = _prepare(reg, target={"root": str(tmp_path)})
    with pytest.raises(InputValidationError):
        prepared.submit({"transport": "smb_content_spider"})


def test_missing_root_rejected_by_schema():
    reg = _reg()
    prepared = _prepare(reg, target={"transport": "local_path"})
    with pytest.raises(InputValidationError):
        prepared.submit({})


def test_secret_param_defaults_suppressed(tmp_path):
    reg = _reg()
    prepared = _prepare(reg, target={"transport": "local_path", "root": str(tmp_path)},
                        cred={"username": "bob", "password": "s3cr3t-pw",
                              "nt_hash": "aad3b435b51404ee..."})
    blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults(), default=str)
    assert "s3cr3t-pw" not in blob and "aad3b435" not in blob
    pw = next(p for p in prepared.schema() if p.name == "password")
    assert pw.secret is True and pw.default is None and pw.resolved is True


# ================================================================== internal fail-closed backstops
def test_internal_no_root_and_unsupported_transport_backstops():
    """White-box: the schema's own ``required``/``choices`` normally block these
    before ``_run`` is reached; these defensive branches are exercised directly."""
    prov = SecretsScanProvider()
    r = prov._run({"transport": "local_path", "root": None}, None, None)
    assert r.status == "inconclusive" and r.public["error_code"] == "no_root"
    r = prov._run({"transport": "bogus", "root": "/x"}, None, None)
    assert r.status == "inconclusive" and r.public["error_code"] == "unsupported_transport"


# ================================================================== wiring
def test_build_registry_include_secrets_scan_wiring(tmp_path):
    fw = make_framework(tmp_path)
    reg1 = build_registry(framework=fw, discover=False, include_secrets_scan=True)
    assert "validation/SECRETS-SCAN" in reg1

    reg0 = build_registry(framework=fw, discover=False)
    assert "validation/SECRETS-SCAN" not in reg0


def test_describe_metadata_lists_transports_and_rule_classes():
    reg = _reg()
    spec = reg.describe("validation/SECRETS-SCAN")
    assert spec.metadata["transports"] == ["local_path", "winrm", "ssh", "manspider"]
    assert set(spec.metadata["rule_classes"]) >= {
        "jwt_token", "github_token", "gitlab_token", "slack_webhook_url",
        "stripe_api_key", "azure_storage_account_key", "basic_auth_in_url",
        "netrc_creds", "npm_token", "docker_registry_creds", "kube_config",
        "terraform_state_or_vars", "htpasswd_hash",
        # regression: pre-existing categories still present
        "ssh_private_key", "putty_private_key", "keepass_db", "pkcs12_bundle",
        "private_key_file", "windows_unattend", "dotnet_config", "dotenv",
        "gpp_groups", "cloud_or_vcs_creds", "service_config_creds",
        "suggestive_name", "private_key_block", "gpp_cpassword",
        "aws_access_key_id", "aws_secret_access_key", "db_connection_string",
        "api_token", "slack_token", "password_assignment",
    }


# ================================================================== ssh wrapper (real bash)
_BASH = shutil.which("bash")
_FIND = shutil.which("find")
_STAT = shutil.which("stat")
_DD = shutil.which("dd")
needs_bash = pytest.mark.skipif(not (_BASH and _FIND and _STAT and _DD),
                                reason="bash/find/stat/dd not available")


def _wrap(root, nonce, **over):
    kw = dict(max_depth=8, max_entries=1000, max_files=50, max_file_bytes=1_000_000,
              max_total_bytes=10_000_000, deadline_s=30)
    kw.update(over)
    return ssh_mod.build_wrapper(str(root), nonce, **kw)


def _run_wrapper(wrapper, tmp_path, *, path_prefix=None):
    benv = dict(os.environ)
    if path_prefix:
        benv["PATH"] = path_prefix + os.pathsep + benv["PATH"]
    proc = subprocess.run([_BASH, "-c", ssh_mod.ship(wrapper)], capture_output=True,
                          text=True, timeout=60, env=benv, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    return proc


@needs_bash
def test_ssh_wrapper_real_bash_round_trip(tmp_path):
    root = tmp_path / "tree"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "secrets.ini").write_text(f"password={SENTINEL_SSH}\n")
    (root / "app.env").write_text("K=v\n")
    (root / "normal.txt").write_text("plain text\n")
    # a symlink must never be followed/shipped (containment, same posture as
    # SHARE-LOOT's _ContainedDir and onhost_search's ReparsePoint skip).
    (root / "sub" / "evil_link.env").symlink_to("/etc/passwd")

    nonce = "deadbeefcafe00112233"
    proc = _run_wrapper(_wrap(root, nonce), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    by_path = dict(rows)
    assert by_path[str(root / "sub" / "secrets.ini")] == f"password={SENTINEL_SSH}\n".encode()
    assert str(root / "app.env") in by_path
    # NOT a rule-pack target name -> never shipped (the prefilter IS the rule pack)
    assert str(root / "normal.txt") not in by_path
    assert not any("evil_link" in p for p in by_path)   # symlink never shipped
    assert done is not None and done["partial"] is False
    assert done["files"] == 2 and done["root_ok"] and done["rules_ok"] and done["find_rc"] == 0


@needs_bash
def test_ssh_wrapper_real_bash_enforces_max_file_bytes(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "secrets.ini").write_text("A" * 500)
    nonce = "aabbccddeeff00112233"
    proc = _run_wrapper(_wrap(root, nonce, max_depth=4, max_entries=100, max_files=10,
                              max_file_bytes=100, max_total_bytes=10_000), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    # over the cap -> its CONTENT is never shipped (empty-data presence record, so
    # the name is still reported) and the skip makes the scan partial.
    assert all(not data for _p, data in rows)
    assert done is not None and done["partial"] is True


@needs_bash
def test_ssh_wrapper_real_bash_enforces_max_files(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    for i in range(3):
        (root / f"f{i}.env").write_text(f"file {i}\n")
    nonce = "0011223344556677889a"
    proc = _run_wrapper(_wrap(root, nonce, max_depth=4, max_entries=100, max_files=1,
                              max_file_bytes=1_000_000, max_total_bytes=10_000), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert len(rows) == 1
    assert done is not None and done["partial"] is True


@needs_bash
def test_ssh_wrapper_real_bash_enforces_total_bytes_entries_and_depth(tmp_path):
    root = tmp_path / "tree"
    (root / "a" / "b" / "c").mkdir(parents=True)
    for name in ("one.env", "two.env"):
        (root / name).write_text("0123456789\n")          # 11 bytes each
    (root / "a" / "b" / "c" / "deep.env").write_text("x\n")
    nonce = "1122334455667788aabb"

    proc = _run_wrapper(_wrap(root, nonce, max_total_bytes=15), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert sum(len(d) for _p, d in rows) <= 15 and done["partial"] is True

    proc = _run_wrapper(_wrap(root, nonce, max_entries=2), tmp_path)
    _rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert done["partial"] is True

    proc = _run_wrapper(_wrap(root, nonce, max_depth=1), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert done["partial"] is True
    assert not any(p.endswith("deep.env") for p, _d in rows)


@needs_bash
def test_ssh_wrapper_real_bash_zero_deadline_is_immediately_partial(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "f.env").write_text("x\n")
    nonce = "99887766554433221100"
    proc = _run_wrapper(_wrap(root, nonce, max_depth=4, max_entries=100, max_files=10,
                              max_file_bytes=1000, max_total_bytes=10_000, deadline_s=0),
                        tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert done is not None and done["partial"] is True


def test_ssh_parse_records_ignores_nonce_less_banner_line():
    nonce = "abc123deadbeef00"
    stdout = (
        "SSH   10.0.0.5  22  target  [*] SSH-2.0-OpenSSH_8.9\n"
        f"SSH   10.0.0.5  22  target  [+] user:{NXC_BANNER_PW} (Pwn3d!)\n"
        f"{nonce}|F|L3RtcC9m|aGVsbG8=\n"
        f"{nonce}|D|1|1|false|1|1|0\n"
    )
    rows, done = ssh_mod.parse_records(stdout, nonce)
    assert rows == [("/tmp/f", b"hello")]
    assert done == {"entries": 1, "files": 1, "partial": False, "root_ok": True,
                    "rules_ok": True, "find_rc": 0, "unscanned": 0, "dropped": 0}
    assert all(NXC_BANNER_PW not in str(r) for r in rows)
    # the 8-field terminator (wrapper-reported unscanned count) parses too
    _rows, done8 = ssh_mod.parse_records(f"{nonce}|D|1|1|true|1|1|0|3\n", nonce)
    assert done8["unscanned"] == 3 and done8["partial"] is True


def test_ssh_parse_records_enforces_local_caps_and_counts_drops():
    """A lying/oversized remote can neither blow the byte caps nor look complete:
    the same caps the remote wrapper enforces are re-applied locally, and every
    refused record is counted (mirrors onhost_search._parse_output)."""
    nonce = "abc123deadbeef00"
    b = lambda s: base64.b64encode(s).decode()      # noqa: E731
    stdout = "\n".join([
        f"{nonce}|F|{b(b'/a')}|{b(b'x' * 10)}",
        f"{nonce}|F|{b(b'/big')}|{b(b'x' * 500)}",          # over per-file cap
        f"{nonce}|F|{b(b'/b')}|{b(b'y' * 10)}",
        f"{nonce}|F|{b(b'/c')}|{b(b'z' * 10)}",             # over total cap
        f"{nonce}|F|!!notbase64!!|{b(b'q')}",               # undecodable
        f"{nonce}|D|5|3|false|1|1|0",
    ]) + "\n"
    rows, done = ssh_mod.parse_records(stdout, nonce, max_files=10, max_bytes=100,
                                       max_total_bytes=20)
    assert [p for p, _d in rows] == ["/a", "/b"]
    assert done["dropped"] == 3


# ------------------------------------------------------------------ BLOCKER-1
@pytest.mark.parametrize("transport", ["winrm", "ssh"])
def test_nxc_runs_under_isolated_per_run_nxc_path(tmp_path, transport, monkeypatch):
    """BLOCKER-1: every nxc invocation carries a PRIVATE per-run NXC_PATH (under
    the run's output dir, mode 0700 while it runs, deleted afterwards) -- never
    the operator's persistent nxc profile."""
    monkeypatch.delenv("NXC_PATH", raising=False)
    path, data = _secret_fixture_row(SENTINEL_SSH)
    runner = _fake_for(transport, [(path, data)])
    out_dir = tmp_path / "out"
    result = _prepare(_reg(), runner=runner, output_dir=out_dir,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"}, cred=_CRED).submit({})
    assert result.status == "complete"
    assert len(runner.envs) == 1
    nxc_path = runner.envs[0].get("NXC_PATH")
    assert nxc_path, "nxc must be given an explicit NXC_PATH"
    assert Path(nxc_path).parent == out_dir          # per-run dir under the output dir
    assert Path(nxc_path).name.startswith(".nxc-secrets-scan-")
    assert Path(nxc_path) != Path(os.path.expanduser("~/.nxc"))
    assert runner.nxc_dir_private_at_run == [True]   # existed + 0700 DURING the run
    assert not Path(nxc_path).exists()               # and is gone afterwards


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
def test_nothing_secret_lands_in_the_default_nxc_log_dir(tmp_path, transport, monkeypatch):
    """BLOCKER-1 (behavioral): a runner that logs like nxc (whole stdout -- which
    carries REVERSIBLE base64 file contents -- into $NXC_PATH, else into its
    default home) leaves NOTHING in the default home, and what it did write to
    the isolated dir is removed with the run."""
    monkeypatch.delenv("NXC_PATH", raising=False)
    default_home = tmp_path / "default-nxc-home"
    path, data = _secret_fixture_row(SENTINEL_SSH)
    runner = _fake_for(transport, [(path, data)], nxc_default_home=default_home)
    out_dir = tmp_path / "out"
    result = _prepare(_reg(), runner=runner, output_dir=out_dir,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"}, cred=_CRED).submit({})
    assert result.status == "complete"
    assert not default_home.exists(), "nxc log reached the operator's default nxc home"
    assert list(out_dir.rglob("nxc.log")) == []      # isolated log deleted with the run
    # non-vacuous: WITHOUT the isolation env the same runner DOES log the framed,
    # reversible base64 of the secret into the default home.
    leak = _fake_for(transport, [(path, data)], nxc_default_home=default_home)
    nonce_cmd = runner.calls[0][-1]
    leak.run(["nxc", transport, "h", "-X", nonce_cmd])        # env=None -> default home
    logged = (default_home / "logs" / "nxc.log").read_text()
    assert base64.b64encode(data).decode() in logged


def test_isolated_nxc_env_defaults_to_system_temp_and_is_cleaned(monkeypatch):
    monkeypatch.delenv("NXC_PATH", raising=False)
    with common_mod.isolated_nxc_env(None) as env:
        p = Path(env["NXC_PATH"])
        assert p.is_dir() and (p.stat().st_mode & 0o777) == 0o700
    assert not p.exists()


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
def test_nxc_isolation_failure_fails_closed_without_running_nxc(tmp_path, transport, monkeypatch):
    def boom(*_a, **_k):
        raise OSError("no space left on device")

    monkeypatch.setattr(common_mod.tempfile, "mkdtemp", boom)
    runner = _fake_for(transport, [])
    result = _prepare(_reg(), runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"}, cred=_CRED).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "nxc_isolation_error"
    assert runner.calls == []            # never fell back to the operator's nxc profile


# ------------------------------------------------------------------ BLOCKER-2
_BAD_SSH_ROOTS = [
    "-delete", "-quit", "-exec rm -rf / ;", "-rf", " -delete", "--help",
    "relative/path", "etc", "./x", "~",
    "/ok;rm -rf /", "/a/$(id)", "/a/`id`", "/a|b", "/a&b", "/a>b", "/a<b", "/a*",
    "/a?b", "/a[b]", "/a{b}", "/a(b)", "/a!b", "/a'b", '/a"b', "/a\\b",
    "/a\nb", "/a\tb", "/a\x00b", "/a/../etc", "/..",
]


@pytest.mark.parametrize("bad_root", _BAD_SSH_ROOTS)
def test_ssh_root_injection_rejected_before_any_command(bad_root):
    """BLOCKER-2: find-option / predicate / shell-metacharacter / relative roots
    are rejected (coded, value never echoed) BEFORE a command is built or run."""
    with pytest.raises(ValueError):
        ssh_mod.build_wrapper(bad_root, "deadbeefcafe0011", max_depth=2, max_entries=10,
                              max_files=1, max_file_bytes=10, max_total_bytes=10,
                              deadline_s=5)
    assert ssh_mod.root_error(bad_root) is not None
    runner = FakeSshRunner([])
    result = SecretsScanProvider()._run(
        {"transport": "ssh", "root": bad_root, "target_host": "h", **_CRED}, runner, None)
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "invalid_root"
    assert runner.calls == []
    # coded only: the offending value is never echoed into the public envelope
    assert set(result.public) == {"capability_id", "status", "transport", "target_host",
                                  "error_code"}


def test_ssh_empty_root_is_rejected():
    with pytest.raises(ValueError):
        ssh_mod.build_wrapper("", "deadbeefcafe0011", max_depth=2, max_entries=10, max_files=1,
                              max_file_bytes=10, max_total_bytes=10, deadline_s=5)
    assert ssh_mod.root_error("") == "root_invalid"


@needs_bash
@pytest.mark.parametrize("bad_root", ["-delete", "-quit", "-exec rm -f canary.env ;"])
def test_ssh_root_dash_delete_never_touches_the_filesystem(tmp_path, bad_root):
    """BLOCKER-2 (behavioral): the exact reviewer payload (root="-delete" ->
    ``find -delete -xdev ...``) is refused and a canary file in the working
    directory of the 'remote' shell survives untouched."""
    canary = tmp_path / "canary.env"
    canary.write_text("do not delete\n")
    runner = LocalBashSshRunner(tmp_path)
    result = _prepare(_reg(), runner=runner,
                      target={"transport": "ssh", "root": bad_root, "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == "inconclusive" and result.public["error_code"] == "invalid_root"
    assert runner.calls == []
    assert canary.read_text() == "do not delete\n"


@needs_bash
def test_ssh_wrapper_defense_in_depth_refuses_a_non_absolute_root_itself(tmp_path):
    """Even if validation were bypassed and a '-delete' ROOT were hand-shipped, the
    wrapper's own absolute-path guard leaves the filesystem untouched. (A directory
    literally named ``-delete`` exists in the shell's cwd, so WITHOUT the guard
    ``[ -d -delete ]`` is true and ``find -P -delete ...`` would wipe the cwd.)"""
    canary = tmp_path / "canary.env"
    canary.write_text("do not delete\n")
    (tmp_path / "-delete").mkdir()
    nonce = "0123456789abcdef0123"
    wrapper = _wrap("/tmp", nonce)
    good = base64.b64encode(b"/tmp").decode()
    evil = base64.b64encode(b"-delete").decode()
    assert good in wrapper
    proc = _run_wrapper(wrapper.replace(good, evil, 1), tmp_path)
    _rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert done["root_ok"] is False and done["files"] == 0
    assert canary.read_text() == "do not delete\n"


@needs_bash
def test_ssh_root_with_spaces_is_allowed_and_scanned(tmp_path):
    root = tmp_path / "dir with space"
    root.mkdir()
    (root / "app.env").write_text("K=v\n")
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == "complete" and result.public["by_category"] == {"dotenv": 1}


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
@pytest.mark.parametrize("host", ["-oProxyCommand=evil", "-x", "a b", "h;id", "h\nx", "10.0.0.0/24"])
def test_remote_host_injection_rejected_before_any_command(transport, host):
    runner = _fake_for(transport, [])
    result = SecretsScanProvider()._run(
        {"transport": transport, "root": _root_for(transport), "target_host": host, **_CRED},
        runner, None)
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "invalid_target_host"
    assert runner.calls == []


# ------------------------------------------------------------------ round-2 HIGH-C
# ONE target is ONE host. nxc expands ``192.0.2.1-2`` / ``a-b`` ranges, CIDR and
# comma lists into MANY hosts that would share one command, one nonce and one
# merged result (a later host's clean result could mask an earlier failure).
_MULTI_HOST = ["192.0.2.1-2", "192.0.2.1-192.0.2.9", "192.168.1-3.5", "192.0.2.1-",
               "10.0.0.0/24", "10.0.0.0/8", "::1/128", "a,b", "host1,host2",
               "192.0.2.1,192.0.2.2", "192.0.2.1, 192.0.2.2", "192.0.2.1 192.0.2.2",
               "1-2", "fe80::1-fe80::5", "10-0-0-1.example.com", "192.0.2.", "[::1]",
               "12345", "1.2.3", "0x7f.1"]
_SINGLE_HOST = ["192.0.2.1", "10.0.0.5", "dc01", "web-01.corp.local", "localhost", "1host",
                "3com-switch.lan", "fe80::1", "2001:db8::1", "fe80::1%eth0", "host.example.com."]


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
@pytest.mark.parametrize("host", _MULTI_HOST)
def test_remote_target_host_ranges_cidr_and_lists_are_rejected_before_any_command(
        transport, host):
    """round-2 HIGH-C: the reviewer's ``192.0.2.1-2`` (and every other multi-host
    spelling) is refused with the coded error and nxc is never run."""
    runner = _fake_for(transport, [])
    result = _prepare(_reg(), runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": host}, cred=_CRED).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "invalid_target_host"
    assert runner.calls == []


@pytest.mark.parametrize("host", _MULTI_HOST)
def test_is_single_host_rejects_every_multi_host_spelling(host):
    assert scan_mod._is_single_host(host) is False


@pytest.mark.parametrize("host", _SINGLE_HOST)
def test_is_single_host_accepts_one_ip_or_one_hostname(host):
    assert scan_mod._is_single_host(host) is True


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
@pytest.mark.parametrize("host", ["192.0.2.1", "dc01", "web-01.corp.local", "2001:db8::1"])
def test_remote_single_host_is_accepted_and_is_the_only_target_word(transport, host):
    path, data = _secret_fixture_row(SENTINEL_SSH)
    runner = _fake_for(transport, [(path, data)])
    result = _prepare(_reg(), runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": host}, cred=_CRED).submit({})
    assert result.status == "complete"
    assert len(runner.calls) == 1 and runner.calls[0][2] == host


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
@pytest.mark.parametrize("user", ["-x", "--help", "bob\nroot", ""])
def test_remote_username_injection_rejected_before_any_command(transport, user):
    runner = _fake_for(transport, [])
    result = SecretsScanProvider()._run(
        {"transport": transport, "root": _root_for(transport), "target_host": "h",
         "username": user, "password": "pw"}, runner, None)
    assert result.status == "inconclusive"
    assert result.public["error_code"] in ("invalid_username", "missing_winrm_auth",
                                           "missing_ssh_auth")
    assert runner.calls == []


@pytest.mark.parametrize("bad_root", ["/etc", "-delete", r"C:\a\..\b", "relative\\dir", "C:rel"])
def test_winrm_root_must_be_a_windows_drive_path(bad_root):
    runner = FakeWinrmRunner([])
    result = SecretsScanProvider()._run(
        {"transport": "winrm", "root": bad_root, "target_host": "h", **_CRED}, runner, None)
    assert result.status == "inconclusive" and result.public["error_code"] == "invalid_root"
    assert runner.calls == []


# ------------------------------------------------------------------ HIGH-1
def _shim(tmp_path, name, body):
    d = tmp_path / "shim"
    d.mkdir(exist_ok=True)
    f = d / name
    f.write_text("#!/bin/bash\n" + body)
    f.chmod(0o755)
    return str(d)


def _toctou_tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "target.env"
    target.write_text("decoy-contents\n")
    outside = tmp_path / "outside-secret.txt"
    outside.write_text(f"password={TOCTOU_SECRET}\n")
    return root, target, outside


def _toctou_shim(tmp_path, where, swap, target, outside, marker, do_swap=None):
    """A shim for ``find`` / ``stat`` / ``dd`` that performs the swap at exactly
    the window named by ``where`` (after find's listing / after the pre-read
    lstat / after the read, before the re-verify). ``do_swap`` overrides the
    shell snippet that performs the swap (used for the ANCESTOR-directory swap)."""
    if do_swap is not None:
        pass
    elif swap == "symlink":
        do_swap = f'rm -f -- "{target}"; ln -s "{outside}" "{target}"'
    else:                                    # a different regular file, new inode
        repl = tmp_path / "replacement.env"
        repl.write_text("replaced-with-another-regular-file\n")
        do_swap = f'mv -f -- "{repl}" "{target}"'
    once = f'if [ ! -e "{marker}" ]; then : > "{marker}"; {do_swap}; fi'
    if where == "find":
        return _shim(tmp_path, "find",
                     f'o=$(mktemp); "{_FIND}" "$@" > "$o"; rc=$?; {once}; cat "$o"; rm -f "$o"; exit $rc\n')
    real = {"stat": _STAT, "dd": _DD}[where]
    # stat: the PRE-read lstat of the target. dd: the (stdin-fed, fd-verified) read
    # of ANY candidate -- it runs once the open descriptor has already been checked.
    cond = ('[ "${@: -1}" = "%s" ]' % target) if where == "stat" else \
           ('[ "$1" = "bs=65536" ]')
    return _shim(tmp_path, where,
                 f'"{real}" "$@"; rc=$?; if {cond}; then {once}; fi; exit $rc\n')


@needs_bash
@pytest.mark.parametrize("where,swap", [("find", "symlink"), ("stat", "symlink"),
                                        ("dd", "symlink"), ("dd", "replace")])
def test_ssh_symlink_or_file_swap_between_listing_and_read_ships_nothing(tmp_path, where, swap):
    """HIGH-1: a regular file swapped for a symlink (or another file) AFTER find
    listed it -- before the lstat, between lstat and open, or between read and
    re-verify -- never ships the symlink target's (or swapped-in) contents."""
    root, target, outside = _toctou_tree(tmp_path)
    marker = tmp_path / "swapped.marker"
    shim = _toctou_shim(tmp_path, where, swap, target, outside, marker)
    nonce = "5566778899aabbccddee"
    proc = _run_wrapper(_wrap(root, nonce), tmp_path, path_prefix=shim)
    assert marker.exists(), "the swap shim never fired (test would be vacuous)"
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    blob = b"".join(d for _p, d in rows)
    assert TOCTOU_SECRET.encode() not in blob
    assert b"replaced-with-another-regular-file" not in blob
    assert str(target) not in [p for p, _d in rows]
    assert done["partial"] is True                    # the skipped file is reported, not hidden


_FD_CHECK = '[ "$real" = "$2" ] || exit 5; '        # the open-descriptor path check in _READ_SNIPPET


def _mutate(wrapper, *, drop_fd_check=False, drop_chain=False, drop_post_verify=False,
            drop_nread=False):
    """Return ``wrapper`` with one family of read-time defenses stripped (the
    mutation-proof tests: each defense must be what stops its attack)."""
    out = []
    for line in wrapper.splitlines():
        if drop_fd_check:
            line = line.replace(_FD_CHECK, "")
        if drop_chain and 'chain_ok "$rel"' in line:
            continue
        if drop_post_verify and ("st2=" in line or "ft2" in line or "ident2" in line):
            continue
        if (drop_post_verify or drop_nread) and "size2" in line and "st2=" not in line \
                and "ft2" not in line:
            continue                                   # the nread-vs-size2 comparison
        if (drop_post_verify or drop_nread) and "nread=$(" in line:
            line = '    nread=0'
        out.append(line)
    mutated = "\n".join(out)
    assert mutated != wrapper, "mutation changed nothing (test would be vacuous)"
    return mutated


@needs_bash
def test_ssh_toctou_mutation_proof_stripping_fd_check_and_reverify_leaks(tmp_path):
    """Non-vacuous: the SAME lstat->open final-component swap DOES ship the target's
    contents from a wrapper with the open-descriptor check and the post-read
    re-verification removed -- proving the test above discriminates, and that
    those defenses are what stop it."""
    root, target, outside = _toctou_tree(tmp_path)
    marker = tmp_path / "swapped.marker"
    shim = _toctou_shim(tmp_path, "stat", "symlink", target, outside, marker)
    nonce = "5566778899aabbccddee"
    mutated = _mutate(_wrap(root, nonce), drop_fd_check=True, drop_post_verify=True)
    proc = _run_wrapper(mutated, tmp_path, path_prefix=shim)
    assert marker.exists()
    rows, _done = ssh_mod.parse_records(proc.stdout, nonce)
    assert TOCTOU_SECRET.encode() in b"".join(d for _p, d in rows)


# ------------------------------------------------------------------ round-2 HIGH-B
# The final-component checks above do not cover an ANCESTOR directory: after find
# lists ``root/sub/target.env``, swapping ``sub`` for a symlink makes stat AND the
# open follow it. The wrapper therefore (1) refuses any candidate with a symlink
# component between the root and the file (pre- AND post-read) and (2) opens the
# file once and checks, on the OPEN descriptor, that the kernel-resolved path is
# exactly ``realpath(root)/<relative path>``.
def _ancestor_tree(tmp_path):
    root = tmp_path / "tree"
    (root / "sub").mkdir(parents=True)
    secret_line = f"password={TOCTOU_SECRET}\n"
    decoy = root / "sub" / "target.env"
    decoy.write_text("d" * len(secret_line))             # same size as the outside file
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "target.env").write_text(secret_line)
    return root, decoy, outside


def _ancestor_cmds(root, outside):
    swap = f'mv -- "{root}/sub" "{root}/sub.real" && ln -s "{outside}" "{root}/sub"'
    restore = f'rm -- "{root}/sub" && mv -- "{root}/sub.real" "{root}/sub"'
    return swap, restore


@needs_bash
@pytest.mark.parametrize("where", ["find", "stat", "dd"])
def test_ssh_ancestor_directory_swapped_for_symlink_ships_nothing(tmp_path, where):
    """HIGH-B: ``sub`` becomes a symlink to a directory holding a secret, after the
    listing / after the pre-read stat / after the read. Nothing at all ships and
    the scan is reported partial with the skipped candidate counted."""
    root, decoy, outside = _ancestor_tree(tmp_path)
    swap, _restore = _ancestor_cmds(root, outside)
    marker = tmp_path / "swapped.marker"
    shim = _toctou_shim(tmp_path, where, None, decoy, outside, marker, do_swap=swap)
    nonce = "a1b2c3d4e5f60718293a"
    proc = _run_wrapper(_wrap(root, nonce), tmp_path, path_prefix=shim)
    assert marker.exists(), "the swap shim never fired (test would be vacuous)"
    assert (root / "sub").is_symlink()
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert TOCTOU_SECRET.encode() not in b"".join(d for _p, d in rows)
    assert [d for _p, d in rows if d] == []              # not even the decoy's bytes
    assert done["partial"] is True and done["unscanned"] >= 1


@needs_bash
def test_ssh_ancestor_swap_each_layer_independently_stops_it_and_both_off_leaks(tmp_path):
    """Non-vacuous: with the swap persisted after the listing, EITHER the per-
    component symlink check or the open-descriptor path check alone ships nothing;
    only with BOTH stripped does the secret ship."""
    nonce = "a1b2c3d4e5f60718293b"

    def run(**mutation):
        base = tmp_path / ("m" + "".join(sorted(mutation)))
        base.mkdir()
        root, decoy, outside = _ancestor_tree(base)
        swap, _restore = _ancestor_cmds(root, outside)
        marker = base / "swapped.marker"
        shim = _toctou_shim(base, "find", None, decoy, outside, marker, do_swap=swap)
        wrapper = _wrap(root, nonce)
        wrapper = _mutate(wrapper, **mutation) if mutation else wrapper
        proc = _run_wrapper(wrapper, base, path_prefix=shim)
        assert marker.exists()
        rows, done = ssh_mod.parse_records(proc.stdout, nonce)
        return b"".join(d for _p, d in rows), done

    secret = TOCTOU_SECRET.encode()
    assert secret not in run()[0]
    assert secret not in run(drop_fd_check=True)[0]                 # chain check stops it
    assert secret not in run(drop_chain=True)[0]                    # fd check stops it
    assert secret in run(drop_fd_check=True, drop_chain=True)[0]    # both gone -> leaks


def _swap_then_restore_stat_shim(tmp_path, root, decoy, outside):
    """``stat`` shim: swap ``sub`` for a symlink right AFTER the pre-read stat of the
    candidate, and swap it back right BEFORE the post-read stat -- so the open
    happens inside the window and every path-string check before/after sees the
    genuine tree."""
    swap, restore = _ancestor_cmds(root, outside)
    cnt = tmp_path / "stat.count"
    body = (f'last="${{@: -1}}"; n=0\n'
            f'if [ "$last" = "{decoy}" ]; then n=$(cat "{cnt}" 2>/dev/null || echo 0); '
            f'n=$((n+1)); echo "$n" > "{cnt}"; if [ "$n" -eq 2 ]; then {restore}; fi; fi\n'
            f'"{_STAT}" "$@"; rc=$?\n'
            f'if [ "$last" = "{decoy}" ] && [ "$n" -eq 1 ]; then {swap}; fi\n'
            f'exit $rc\n')
    return _shim(tmp_path, "stat", body), cnt


@needs_bash
def test_ssh_ancestor_swap_and_restore_around_the_open_ships_nothing(tmp_path):
    """HIGH-B (the nasty variant): ``sub`` is a symlink ONLY while the file is
    opened, and would be restored before the re-verification. Every path-string
    check (chain, inode) passes on both sides of that window; only the check on the
    open descriptor itself catches it -- here it refuses the read outright, so the
    post-read stat (where the shim restores ``sub``) is never even reached. The
    mutation test below shows the restore DOES launder the read without that check."""
    root, decoy, outside = _ancestor_tree(tmp_path)
    shim, cnt = _swap_then_restore_stat_shim(tmp_path, root, decoy, outside)
    nonce = "a1b2c3d4e5f60718293c"
    proc = _run_wrapper(_wrap(root, nonce), tmp_path, path_prefix=shim)
    assert cnt.read_text().strip() == "1", "the swap must have fired (test not vacuous)"
    assert (root / "sub").is_symlink()
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert TOCTOU_SECRET.encode() not in b"".join(d for _p, d in rows)
    assert [d for _p, d in rows if d] == []
    assert done["partial"] is True and done["unscanned"] >= 1


@needs_bash
def test_ssh_ancestor_swap_and_restore_mutation_proof_only_the_fd_check_stops_it(tmp_path):
    """Non-vacuous: strip ONLY the open-descriptor path check and the same swap-and-
    restore ships the outside secret -- the chain/inode re-verification cannot see it."""
    root, decoy, outside = _ancestor_tree(tmp_path)
    shim, cnt = _swap_then_restore_stat_shim(tmp_path, root, decoy, outside)
    nonce = "a1b2c3d4e5f60718293d"
    proc = _run_wrapper(_mutate(_wrap(root, nonce), drop_fd_check=True), tmp_path,
                        path_prefix=shim)
    assert cnt.read_text().strip() == "2"
    rows, _done = ssh_mod.parse_records(proc.stdout, nonce)
    assert TOCTOU_SECRET.encode() in b"".join(d for _p, d in rows)


@needs_bash
def test_ssh_ancestor_swap_through_the_provider_is_incomplete_and_leaks_nothing(tmp_path):
    """End to end (``_prepare`` -> real bash): the ancestor swap leaves the scan
    ``incomplete`` with the skipped candidate counted, and no secret anywhere."""
    root, decoy, outside = _ancestor_tree(tmp_path)
    swap, _restore = _ancestor_cmds(root, outside)
    marker = tmp_path / "swapped.marker"
    shim = _toctou_shim(tmp_path, "find", None, decoy, outside, marker, do_swap=swap)
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path, path_prefix=shim),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({})
    assert marker.exists()
    assert result.status == "incomplete" and result.public["partial"] is True
    assert result.public["unscanned"] >= 1
    assert TOCTOU_SECRET not in _public_blob(result)
    assert TOCTOU_SECRET not in json.dumps(result.private, default=str)


@needs_bash
def test_ssh_ordinary_nested_tree_is_still_fully_scanned_by_the_fd_bound_read(tmp_path):
    """Regression guard for the new read path: deep nesting, spaces in names, and a
    root reached through a symlinked PARENT (realpath) all still ship and complete."""
    real_parent = tmp_path / "realparent"
    (real_parent / "tree" / "a b" / "c").mkdir(parents=True)
    (real_parent / "tree" / "a b" / "c" / "app.env").write_text(f"K={SENTINEL_SSH}\n")
    (real_parent / "tree" / "top.env").write_text("T=1\n")
    (tmp_path / "linkparent").symlink_to(real_parent)
    root = tmp_path / "linkparent" / "tree"              # root itself is a real dir
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == "complete" and result.public["unscanned"] == 0
    assert result.public["by_category"] == {"dotenv": 2}
    assert result.public["files_fetched"] == 2


# ------------------------------------------------------------------ round-2 HIGH-D
def _grow_after_first_stat_shim(tmp_path, target, to_bytes):
    """``stat`` shim: the FIRST stat of ``target`` reports its small size, then the
    file is grown to ``to_bytes`` -- the 'candidate grew past the cap after the
    stat' race."""
    marker = tmp_path / "grown.marker"
    body = (f'"{_STAT}" "$@"; rc=$?\n'
            f'if [ "${{@: -1}}" = "{target}" ] && [ ! -e "{marker}" ]; then : > "{marker}"; '
            f'head -c {int(to_bytes)} /dev/zero | tr "\\0" "g" >> "{target}"; fi\n'
            f'exit $rc\n')
    return _shim(tmp_path, "stat", body), marker


@needs_bash
def test_ssh_file_growing_past_the_cap_after_the_stat_is_partial_with_honest_accounting(tmp_path):
    """HIGH-D: a 101-byte candidate (under a 128-byte cap) that grows to 29KB after
    the stat used to ship its 128-byte prefix as a COMPLETE read (``partial=false``,
    stale size accounting). It is now flagged partial and counted unscanned."""
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "app.env"
    target.write_text("K=" + "a" * 98 + "\n")
    assert target.stat().st_size == 101
    shim, marker = _grow_after_first_stat_shim(tmp_path, target, 29_000)
    nonce = "b1b2c3d4e5f60718293a"
    proc = _run_wrapper(_wrap(root, nonce, max_file_bytes=128), tmp_path, path_prefix=shim)
    assert marker.exists() and target.stat().st_size > 29_000
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert [len(d) for _p, d in rows] == [128]          # only the capped prefix was read
    assert done["partial"] is True and done["unscanned"] == 1
    assert done["files"] == 1


@needs_bash
def test_ssh_file_growth_through_the_provider_is_incomplete_not_complete(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "app.env"
    target.write_text("K=" + "a" * 98 + "\n")
    shim, marker = _grow_after_first_stat_shim(tmp_path, target, 29_000)
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path, path_prefix=shim),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({"max_file_bytes": 128})
    assert marker.exists()
    assert result.status == "incomplete" and result.public["partial"] is True
    assert result.public["unscanned"] >= 1
    # non-vacuous control: the SAME file with no growth is complete / fully scanned
    control = tmp_path / "control"
    control.mkdir()
    (control / "app.env").write_text("K=" + "a" * 98 + "\n")
    ok = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                  target={"transport": "ssh", "root": str(control), "target_host": "h"},
                  cred=_CRED).submit({"max_file_bytes": 128})
    assert ok.status == "complete" and ok.public["unscanned"] == 0


@needs_bash
def test_ssh_file_growth_mutation_proof_without_the_nread_check_reports_complete(tmp_path):
    """Non-vacuous: with the post-read byte accounting stripped, the same growth
    race is reported ``partial=false`` -- the exact reviewer symptom."""
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "app.env"
    target.write_text("K=" + "a" * 98 + "\n")
    shim, marker = _grow_after_first_stat_shim(tmp_path, target, 29_000)
    nonce = "b1b2c3d4e5f60718293b"
    wrapper = _mutate(_wrap(root, nonce, max_file_bytes=128), drop_nread=True)
    proc = _run_wrapper(wrapper, tmp_path, path_prefix=shim)
    assert marker.exists()
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert [len(d) for _p, d in rows] == [128]
    assert done["partial"] is False and done["unscanned"] == 0


@needs_bash
def test_ssh_find_never_follows_symlinked_directories(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secrets.env").write_text(f"password={TOCTOU_SECRET}\n")
    (root / "linkdir").symlink_to(outside)
    nonce = "0a1b2c3d4e5f60718293"
    proc = _run_wrapper(_wrap(root, nonce), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert rows == [] and done["root_ok"] is True
    assert TOCTOU_SECRET not in proc.stdout


# ------------------------------------------------------------------ HIGH-2
@needs_bash
def test_ssh_nonexistent_root_is_inconclusive_not_complete(tmp_path):
    """HIGH-2: the reviewer's repro -- a nonexistent root used to report
    ``D|0|0|false`` => ``complete``. It is now a coded ``inconclusive``."""
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                      target={"transport": "ssh", "root": str(tmp_path / "does-not-exist"),
                              "target_host": "h"}, cred=_CRED).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "root_unreadable"


@needs_bash
def test_ssh_root_that_is_a_file_or_symlink_is_inconclusive(tmp_path):
    f = tmp_path / "afile"
    f.write_text("x")
    link = tmp_path / "alink"
    link.symlink_to(tmp_path)
    for root in (f, link):
        result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                          target={"transport": "ssh", "root": str(root),
                                  "target_host": "h"}, cred=_CRED).submit({})
        assert result.status == "inconclusive" and result.public["error_code"] == "root_unreadable"


@needs_bash
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores chmod 000")
def test_ssh_unreadable_subdirectory_is_incomplete_not_complete(tmp_path):
    """HIGH-2: a traversal error (find exit status != 0) is captured and the
    scan is ``incomplete`` (partial) -- the readable files are still reported."""
    root = tmp_path / "tree"
    (root / "locked").mkdir(parents=True)
    (root / "locked" / "secrets.env").write_text("password=hidden-in-locked\n")
    (root / "open.env").write_text(f"password={SENTINEL_SSH}\n")
    os.chmod(root / "locked", 0o000)
    try:
        result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                          target={"transport": "ssh", "root": str(root), "target_host": "h"},
                          cred=_CRED).submit({})
    finally:
        os.chmod(root / "locked", 0o755)
    assert result.status == "incomplete"
    assert result.public["partial"] is True
    assert "password_assignment" in result.public["by_category"]    # forgiving: hit kept


@pytest.mark.parametrize("done,expect_status,expect_code", [
    ({"root_ok": False}, "inconclusive", "root_unreadable"),
    ({"rules_ok": False}, "inconclusive", "rules_unusable"),
    ({"find_rc": 1}, "incomplete", None),           # traversal error
    ({"find_rc": 124}, "incomplete", None),         # find killed by its timeout
    ({"find_rc": -1}, "incomplete", None),          # no RC record at all
])
def test_ssh_done_marker_health_fields_are_honoured(done, expect_status, expect_code):
    runner = FakeSshRunner([("sub/secrets.ini", b"password=abcdef\n")], done=done)
    result = _prepare(_reg(), runner=runner,
                      target={"transport": "ssh", "root": "/x", "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == expect_status
    if expect_code:
        assert result.public["error_code"] == expect_code
    else:
        assert result.public["partial"] is True and result.public["findings"] >= 1


def test_ssh_record_refused_by_local_caps_makes_scan_incomplete():
    """A remote that ships more than the local caps allow cannot look complete."""
    runner = FakeSshRunner([("sub/secrets.ini", b"password=" + b"A" * 200 + b"\n")])
    result = _prepare(_reg(), runner=runner,
                      target={"transport": "ssh", "root": "/x", "target_host": "h"},
                      cred=_CRED).submit({"max_file_bytes": 50})
    assert result.status == "incomplete"
    assert result.public["unscanned"] == 1 and result.public["files_fetched"] == 0


@pytest.mark.parametrize("done,expect_status,code", [
    ({"entries": 0, "files": 0, "partial": True}, "inconclusive", "root_unreadable"),
    ({"entries": 0, "files": 0, "partial": False}, "complete", None),   # genuinely empty dir
])
def test_winrm_unreadable_root_is_inconclusive_empty_root_is_complete(done, expect_status, code):
    result = _prepare(_reg(), runner=FakeWinrmRunner([], done=done),
                      target={"transport": "winrm", "root": r"C:\loot", "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == expect_status
    assert result.public.get("error_code") == code


def test_winrm_row_refused_by_local_caps_makes_scan_incomplete():
    runner = FakeWinrmRunner([("sub/secrets.ini", b"password=" + b"A" * 200 + b"\n")])
    result = _prepare(_reg(), runner=runner,
                      target={"transport": "winrm", "root": r"C:\loot", "target_host": "h"},
                      cred=_CRED).submit({"max_file_bytes": 50})
    assert result.status == "incomplete" and result.public["unscanned"] == 1


# ------------------------------------------------------------------ HIGH-3
def _local_tree(tmp_path, files):
    root = tmp_path / "root"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def test_local_total_byte_budget_is_enforced_and_reported(tmp_path):
    """HIGH-3: ``max_total_bytes=1`` used to read 34 bytes and report complete."""
    body = f"password={SENTINEL_LOCAL}\n"
    root = _local_tree(tmp_path, {"secrets.ini": body})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}
                      ).submit({"max_total_bytes": 1})
    pub = result.public
    assert result.status == "incomplete" and pub["partial"] is True
    assert pub["bytes_fetched"] <= 1 and pub["files_fetched"] == 0
    assert pub["unscanned"] == 1
    assert pub["files_scanned"] == 1                    # honest coverage: seen, NOT scanned
    assert "password_assignment" not in pub["by_category"]
    assert pub["by_category"] == {"suggestive_name": 1}  # the NAME is still reported
    assert SENTINEL_LOCAL not in _public_blob(result)


def test_local_total_budget_is_shared_across_files(tmp_path):
    root = _local_tree(tmp_path, {"a.env": "A" * 100, "b.env": "B" * 100, "c.env": "C" * 100})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}
                      ).submit({"max_total_bytes": 250})
    pub = result.public
    assert pub["bytes_fetched"] <= 250 and pub["files_fetched"] == 2
    assert result.status == "incomplete" and pub["unscanned"] == 1


def test_local_max_files_leaves_candidate_unscanned_and_says_so(tmp_path):
    """HIGH-3: ``max_files=1`` with 2 candidates used to leave the 2nd unscanned
    yet report ``complete``."""
    root = _local_tree(tmp_path, {"a.env": "K=1\n", "b.env": "K=2\n"})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}
                      ).submit({"max_files": 1})
    pub = result.public
    assert result.status == "incomplete" and pub["partial"] is True
    assert pub["files_fetched"] == 1 and pub["unscanned"] == 1 and pub["files_scanned"] == 2


def test_local_oversize_candidate_is_reported_not_silently_skipped(tmp_path):
    root = _local_tree(tmp_path, {"secrets.ini": "password=" + "A" * 500})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}
                      ).submit({"max_file_bytes": 100})
    assert result.status == "incomplete" and result.public["unscanned"] == 1


def test_local_within_budget_is_still_complete(tmp_path):
    """Control: no budget pressure -> complete, nothing unscanned."""
    root = _local_tree(tmp_path, {"a.env": "K=1\n", "b.env": "K=2\n", "readme.md": "hi\n"})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}
                      ).submit({"max_files": 2, "max_total_bytes": 1000})
    assert result.status == "complete" and result.public["unscanned"] == 0


def test_local_unreadable_listing_of_a_subdir_is_incomplete(tmp_path, monkeypatch):
    from purplesploit.validation.executors import mount_reader
    root = _local_tree(tmp_path, {"a.env": "K=1\n"})
    (root / "sub").mkdir()
    real = mount_reader._ContainedDir.list_dir

    def flaky(self, relpath, limit):
        if relpath == "sub":
            raise PermissionError("denied")
        return real(self, relpath, limit)

    monkeypatch.setattr(mount_reader._ContainedDir, "list_dir", flaky)
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}).submit({})
    assert result.status == "incomplete" and "dotenv" in result.public["by_category"]


# ------------------------------------------------------------------ HIGH-4 / round-2 HIGH-A
# The shared content patterns are at their ORIGINAL match behavior (SHARE-LOOT and
# HOST-FILE-SEARCH depend on it); ReDoS is bounded by gating the WORK SECRETS-SCAN
# feeds them (``content_work_estimate``), never by changing a pattern.
_BOUND_S = 3.0           # generous: gate-passing inputs are budgeted at ~1s of regex work
_REDOS_N = 262_144
_MB_INPUT = 900_000      # a "pathological MB input" that still fits the default per-file cap

_ORIGINAL_JWT = rb"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"

_JWT_HDR = b"eyJhbGciOiJIUzI1NiJ9"
_JWT_SIG = b"dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
_JWT_REAL = _JWT_HDR + b".eyJzdWIiOiIxMjM0NTY3ODkwIn0." + _JWT_SIG
_JWT_17K = _JWT_HDR + b"." + b"A" * 17_371 + b"." + _JWT_SIG        # the reviewer's long-segment case


def _timed(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    return out, time.perf_counter() - t0


def _cats(blob: bytes) -> set:
    return {f.category for f in loot_rules.content_findings(blob)}


def test_jwt_pattern_is_the_original_verbatim():
    """HIGH-A: the shared jwt rule must be byte-for-byte the pre-change pattern."""
    pats = {rx.pattern: cat for rx, cat in loot_rules._CONTENT_RULES}
    assert pats[_ORIGINAL_JWT] == "jwt_token"


def test_restored_jwt_pattern_matches_the_reviewers_cases_and_the_basics():
    """HIGH-A (the regression): a ``-``-prefixed token and a ~17k-char payload
    segment matched with the original pattern, and must match again."""
    assert "jwt_token" in _cats(b"Authorization: Bearer " + _JWT_REAL)
    assert "jwt_token" in _cats(b'token="' + _JWT_REAL + b'"')
    assert "jwt_token" in _cats(b"-" + _JWT_REAL)                      # '-'-prefixed
    assert "jwt_token" in _cats(b"token-" + _JWT_REAL)
    assert "jwt_token" in _cats(_JWT_17K)                              # 17,371-char payload
    assert "jwt_token" in _cats(b"x=" + _JWT_17K + b"\n")
    assert "jwt_token" not in _cats(b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0")   # 2 segments
    assert "jwt_token" not in _cats(b"eyJshort.a.b")                                       # too short
    assert "jwt_token" not in _cats(b"x" + _JWT_REAL)               # not at a token boundary


@pytest.mark.parametrize("name,blob", [("dash-prefixed", b"-" + _JWT_REAL),
                                       ("17k-payload", _JWT_17K)])
def test_secrets_scan_still_detects_the_restored_jwt_cases_end_to_end(tmp_path, name, blob):
    """The same two cases through the SECRETS-SCAN gate: they are real findings,
    NOT skipped as 'too expensive'."""
    root = _local_tree(tmp_path, {"secrets.ini": blob.decode() + "\n"})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}).submit({})
    assert result.public["by_category"].get("jwt_token") == 1, name
    assert result.public["content_skipped"] == 0 and result.status == "complete"


# the pre-change loot_secrets patterns, verbatim: the shared function must STILL equal
# them (a future "linearizing" rewrite of a shared pattern would change the match set).
_OLD_PATTERNS = [
    ("private_key", re.compile(
        r"-----BEGIN (?P<label>(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY)-----"
        r".*?-----END (?P=label)-----", re.S), 0),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), 0),
    ("gpp_cpassword", re.compile(r'cpassword\s*=\s*"([^"]+)"', re.I), 1),
    ("aws_secret_access_key", re.compile(
        r"aws_secret_access_key\s*[=:]\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s;<>]+))", re.I), None),
    ("api_token", re.compile(
        r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[=:]\s*"
        r"(?:\"([^\"]+)\"|'([^']+)'|([^\s;<>]+))", re.I), None),
    ("password", re.compile(
        r"(?<![\w])(?:[\w-]*password|[\w-]*passwd|pwd|pass)\s*[=:]\s*"
        r"(?:\"([^\"]+)\"|'([^']+)'|([^\s;<>]+))", re.I), None),
]


def _old_loot_secrets(technique, location, data):
    reveals = []
    for view in loot_rules._decoded_text_views(data):
        for kind, pattern, group in _OLD_PATTERNS:
            for match in pattern.finditer(view):
                value = (match.group(group) if group is not None
                         else next((v for v in match.groups() if v is not None), ""))
                if kind == "password" and match.group(0).lower().startswith("cpassword"):
                    continue
                reveal = SecretReveal(technique, kind, location, value)
                if value and reveal not in reveals:
                    reveals.append(reveal)
    if data.startswith((b"PuTTY-User-Key-File-2:", b"PuTTY-User-Key-File-3:")):
        reveals.append(SecretReveal(technique, "private_key", location, data.decode("utf-8")))
    return reveals


def test_shared_loot_secrets_still_equals_the_original_patterns():
    """HIGH-A: differential, original patterns vs the shared ``loot_secrets``."""
    toks = ["-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
            "-----END PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", "MIIBxxxx\n",
            "password=", "passwd:", "pwd=", "pass =", "db-password=", "-password=", "--passwd=",
            "x-pass=", "a-b-c-", "-", 'cpassword="abc"', '-cpassword="abc"', "foo", "bar ",
            "\n", " ", "=", ":", '"val"', "'v2'", "secret", "AKIA" + "A" * 16, "xoxb-" + "1" * 12,
            "api_key=abcdefghij", "aws_secret_access_key=" + "k" * 20, "Pass", "PASSWORD=", "_", "x"]
    rng = random.Random(1234)
    for _ in range(1500):
        data = "".join(rng.choice(toks) for _ in range(rng.randint(1, 14))).encode()
        assert _reveal_common.loot_secrets("T", "loc", data) == _old_loot_secrets("T", "loc", data), data


def test_private_key_block_reveals_unchanged():
    rsa = ("-----BEGIN RSA PRIVATE KEY-----\nMIIBxxxx\n-----END RSA PRIVATE KEY-----")
    both = rsa + "\nnoise\n-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----\n"
    got = [r.value for r in _reveal_common.loot_secrets("T", "loc", both.encode())
           if r.kind == "private_key"]
    assert got == [rsa, "-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----"]
    mismatched = "-----BEGIN RSA PRIVATE KEY-----\nQQ==\n-----END EC PRIVATE KEY-----"
    assert not [r for r in _reveal_common.loot_secrets("T", "loc", mismatched.encode())
                if r.kind == "private_key"]


# ---- bounded WORK: adversarial inputs at 256KB / ~1MB --------------------------
_ADVERSARIAL = {
    "dash": b"-" * _REDOS_N, "a": b"a" * _REDOS_N,
    "eyJ-run": b"eyJ-" * (_REDOS_N // 4),
    "pass-run": b"password " * (_REDOS_N // 9), "pw-eq-run": b"password=" * (_REDOS_N // 9),
    "pw-dash": b"a-" * (_REDOS_N // 2) + b"password",
    "proto": b"://a:" * (_REDOS_N // 5), "acctkey": b"AccountKey=" + b"A" * _REDOS_N,
    "begin": b"-----BEGIN PRIVATE KEY-----\n" * (_REDOS_N // 28),
    "begin-rsa": b"-----BEGIN RSA PRIVATE KEY-----\n" * (_REDOS_N // 32),
    "slack-url": b"https://hooks.slack.com/services/" + b"A" * _REDOS_N,
    "ghp": b"ghp_" * (_REDOS_N // 4), "glpat": b"glpat-" + b"A" * _REDOS_N,
    "conn": b"connection string " * (_REDOS_N // 18), "api": b"api_key= " * (_REDOS_N // 9),
}
# the families the UNCHANGED rules are quadratic on (measured: 0.6s/2.4s/10s at 32K/64K/128K)
_QUADRATIC = {"dash", "eyJ-run", "pw-dash", "begin", "begin-rsa"}


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_rule_work_is_linear_except_where_the_estimate_gates_it(name):
    """Sweep over every content rule (and the shared ``loot_secrets``): each family is
    either LINEAR under the unchanged rules (timed here, and NOT gated -- the gate
    must not needlessly skip linear shapes) or one of the known quadratic shapes,
    which the work estimate flags (and is itself fast)."""
    buf = _ADVERSARIAL[name]
    est, est_dt = _timed(common_mod.content_work_estimate, buf)
    assert est_dt < _BOUND_S, f"estimator took {est_dt:.2f}s on {name}"
    if name in _QUADRATIC:
        assert est > common_mod._FILE_WORK_BUDGET, f"{name}: quadratic shape not gated (est={est})"
        return
    assert est <= common_mod._FILE_WORK_BUDGET, f"{name}: linear shape wrongly gated (est={est})"
    _f, dt = _timed(loot_rules.content_findings, buf)
    assert dt < _BOUND_S, f"content_findings[{name}] took {dt:.2f}s"
    _r, dt = _timed(_reveal_common.loot_secrets, "T", "loc", buf)
    assert dt < _BOUND_S, f"loot_secrets[{name}] took {dt:.2f}s"


_PATHOLOGICAL = {
    "eyJ-run": lambda n: b"eyJ-" * (n // 4),
    "password-hyphen-run": lambda n: b"a-" * (n // 2),
    "glpat-run": lambda n: b"glpat-" * (n // 6),
    "unicode-hyphen-run": lambda n: "\u00e9-".encode() * (n // 3),
    "utf16-hyphen-run": lambda n: ("a-" * (n // 4)).encode("utf-16-le"),
    "pem-begin-no-end": lambda n: b"-----BEGIN PRIVATE KEY-----\n" * (n // 28),
    "base64url-blob": lambda n: b"Ab3-_xYz" * (n // 8),
}


@pytest.mark.parametrize("name", sorted(_PATHOLOGICAL))
def test_pathological_megabyte_input_is_bounded_by_the_work_gate_not_a_changed_pattern(
        tmp_path, name):
    """HIGH-A: a ~1MB adversarial file used to pin the CPU for MINUTES (the original
    patterns are quadratic, ``re`` is uninterruptible). SECRETS-SCAN now estimates the
    work first: the file is not content-scanned, is counted ``unscanned`` and the
    scan is ``incomplete`` -- all well inside the time bound -- and the shared
    patterns are untouched (see ``test_jwt_pattern_is_the_original_verbatim``)."""
    buf = _PATHOLOGICAL[name](_MB_INPUT)
    root = tmp_path / "root"
    root.mkdir()
    (root / "secrets.ini").write_bytes(buf)
    t0 = time.perf_counter()
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}).submit({})
    dt = time.perf_counter() - t0
    assert dt < _BOUND_S, f"scan of a pathological MB file took {dt:.2f}s"
    assert result.status == "incomplete" and result.public["partial"] is True
    assert result.public["unscanned"] == 1 and result.public["content_skipped"] == 1
    # the filename rule still applies; no content finding exists
    assert result.public["by_category"] == {"suggestive_name": 1}


@pytest.mark.parametrize("name", ["eyJ-run", "password-hyphen-run", "glpat-run",
                                  "utf16-hyphen-run", "pem-begin-no-end"])
def test_work_estimate_is_a_sound_bound_for_inputs_the_gate_lets_through(name):
    """Calibration: grow the input until the estimate is just under the budget;
    the REAL (unchanged) rules must then finish in bounded time -- i.e. the gate's
    'ok' really means 'cheap'. (Estimate ~= regex steps; ~1s budget, 3s bound.)"""
    gen = _PATHOLOGICAL[name]
    n = 2048
    while common_mod.content_work_estimate(gen(n * 2)) <= common_mod._FILE_WORK_BUDGET and n < 1 << 20:
        n *= 2
    buf = gen(n)
    assert common_mod.content_work_estimate(buf) <= common_mod._FILE_WORK_BUDGET
    _f, dt = _timed(loot_rules.content_findings, buf)
    assert dt < _BOUND_S, f"content_findings took {dt:.2f}s at n={n}"
    _r, dt = _timed(_reveal_common.loot_secrets, "T", "loc", buf)
    assert dt < _BOUND_S, f"loot_secrets took {dt:.2f}s at n={n}"


def test_gate_does_not_change_detection_on_ordinary_large_content(tmp_path):
    """A big ordinary file is scanned in full -- same findings as the unchanged rules
    produce directly -- and is not counted as skipped."""
    body = ("# config\nname=value\n" * 20_000
            + f"password={SENTINEL_LOCAL}\n" + "-----BEGIN RSA PRIVATE KEY-----\nQQ==\n"
            "-----END RSA PRIVATE KEY-----\n").encode()
    assert len(body) < 1_000_000
    root = tmp_path / "root"
    root.mkdir()
    (root / "secrets.ini").write_bytes(body)
    session = common_mod.ScanSession(bounds=common_mod.ScanBounds())
    session.record("local_path", "local", "secrets.ini", body)
    assert session.content_skipped == 0
    direct = {f.category for f in loot_rules.content_findings(body)} | {"suggestive_name"}
    assert set(session.by_category) == direct
    assert any(r.kind == "private_key" for r in session.reveals)
    assert any(r.value == SENTINEL_LOCAL for r in session.reveals)


def test_session_work_budget_is_enforced_across_files(monkeypatch):
    """Many individually-cheap-enough files cannot add up to unbounded CPU: once the
    session budget is spent, later content is skipped (counted) while earlier files
    were scanned."""
    monkeypatch.setattr(common_mod, "_SESSION_WORK_BUDGET", 5_000_000)
    blob = b"a-" * 1500 + b"\npassword=x\n"                 # est ~ 2.3M
    assert 1_000_000 < common_mod.content_work_estimate(blob) < 5_000_000
    session = common_mod.ScanSession(bounds=common_mod.ScanBounds())
    for i in range(5):
        session.record("local_path", "local", f"f{i}.ini", blob)
    assert session.content_skipped >= 2 and session.work_used <= 5_000_000
    assert session.files_scanned == 5 and 1 <= session.content_skipped < 5
    assert session.public_summary()["content_skipped"] == session.content_skipped


@pytest.mark.parametrize("transport", ["ssh", "winrm"])
def test_remote_pathological_file_is_counted_unscanned_not_complete(transport):
    """The gate lives in ScanSession, so it covers the remote transports too."""
    path = "/x/secrets.ini" if transport == "ssh" else r"C:\loot\secrets.ini"
    runner = _fake_for(transport, [(path, _PATHOLOGICAL["password-hyphen-run"](_MB_INPUT))])
    t0 = time.perf_counter()
    result = _prepare(_reg(), runner=runner,
                      target={"transport": transport, "root": _root_for(transport),
                              "target_host": "h"}, cred=_CRED).submit({})
    assert time.perf_counter() - t0 < _BOUND_S
    assert result.status == "incomplete"
    assert result.public["unscanned"] >= 1 and result.public["content_skipped"] == 1


# ------------------------------------------------------------------ HIGH-5
# one sample path per FETCH rule (and per presence-only rule): drift guard -- adding
# or changing a rule without a sample here fails ``test_rule_samples_cover_the_pack``.
_FETCH_SAMPLES = {
    "ssh_private_key": ".ssh/id_rsa",
    "putty_private_key": "keys/server.ppk",
    "private_key_file": "certs/server.pem",
    "windows_unattend": "Panther/Unattend.xml",
    "dotnet_config": "site/Web.config",
    "dotenv": "app/.env",
    "gpp_groups": "Policies/Groups.xml",
    "cloud_or_vcs_creds": ".aws/credentials",
    "service_config_creds": "home/.pgpass",
    "netrc_creds": "home/.netrc",
    "npm_token": "home/.npmrc",
    "docker_registry_creds": "home/.docker/config.json",
    "kube_config": "home/.kube/config",
    "terraform_state_or_vars": "infra/terraform.tfstate",
    "htpasswd_hash": "web/.htpasswd",
    "suggestive_name": "notes/my-credentials.txt",
}
_PRESENCE_SAMPLES = {"keepass_db": "vault/db.kdbx", "pkcs12_bundle": "certs/bundle.pfx"}
_NEGATIVE_SAMPLES = ["docs/readme.md", "src/main.py", "logs/app.log", "data/table.csv"]
# a name a fetch rule matches but should_fetch refuses (binary ext): reported by NAME only
_BINARY_NAMED = ["img/secrets.png", "bin/credentials.exe"]


def test_rule_samples_cover_the_pack():
    fetch_cats = {cat for _rx, cat, fetch in loot_rules._FILENAME_RULES if fetch}
    presence_cats = {cat for _rx, cat, fetch in loot_rules._FILENAME_RULES if not fetch}
    assert fetch_cats == set(_FETCH_SAMPLES), "add/remove a sample for the changed fetch rule"
    assert presence_cats == set(_PRESENCE_SAMPLES), "add/remove a presence sample"
    for cat, rel in _FETCH_SAMPLES.items():
        assert loot_rules.should_fetch(rel, 10, 1000), (cat, rel)
        assert cat in {f.category for f in loot_rules.filename_findings(rel)}, (cat, rel)
    for rel in _NEGATIVE_SAMPLES:
        assert not loot_rules.should_fetch(rel, 10, 1000) and not loot_rules.filename_findings(rel)
    for rel in _BINARY_NAMED:
        assert not loot_rules.should_fetch(rel, 10, 1000) and loot_rules.filename_findings(rel)


def test_every_pack_pattern_has_a_posix_ere_translation_and_python_regex_text():
    fetch, presence, binary = ssh_mod.rule_patterns()
    assert len(fetch) == len(_FETCH_SAMPLES) and len(presence) == len(_PRESENCE_SAMPLES)
    assert binary and not any("(?" in p or "\\d" in p for p in fetch + presence + [binary])
    # the winrm prefilter reads EXACTLY the pack's pattern text
    s = scan_mod._winrm_rule_settings()
    assert s == {"fetch": loot_rules.fetch_filename_patterns(),
                 "pres": loot_rules.presence_filename_patterns(),
                 "bin": loot_rules.binary_ext_pattern()}


def _materialise(root, rels, text="K=1\n"):
    for rel in rels:
        p = Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


@needs_bash
@pytest.mark.parametrize("category,rel", sorted(_FETCH_SAMPLES.items()))
def test_ssh_tree_with_ONLY_one_rule_target_file_fires_its_rule(tmp_path, category, rel):
    """HIGH-5: the prefilter used to exclude .kube/config, kubeconfig,
    terraform.tfstate, ... so a tree holding only those returned ``complete`` with
    ZERO findings. Every fetch rule's own filename now gets shipped + scored."""
    root = tmp_path / "tree"
    _materialise(root, [rel])
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == "complete", result.public
    assert category in result.public["by_category"], result.public["by_category"]
    assert result.public["files_fetched"] == 1


@needs_bash
@pytest.mark.parametrize("rel", ["a/kubeconfig", "x/.git-credentials", "y/app.tfvars", "z/.my.cnf"])
def test_ssh_additional_rule_alternations_fire(tmp_path, rel):
    root = tmp_path / "tree"
    _materialise(root, [rel])
    result = _prepare(_reg(), runner=LocalBashSshRunner(tmp_path),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == "complete" and result.public["findings"] >= 1


@needs_bash
def test_ssh_remote_set_equals_the_local_rule_decision_for_a_mixed_tree(tmp_path):
    """Parity (bash ERE vs Python ``re``, case-folded): the files the wrapper
    SHIPS WITH CONTENT are exactly ``loot_rules.should_fetch``'s; presence-only /
    binary-named files are announced with empty data; the rest are not listed --
    and the provider's findings equal the local transport's on the same tree."""
    root = tmp_path / "tree"
    _materialise(root, list(_FETCH_SAMPLES.values()) + _NEGATIVE_SAMPLES)
    _materialise(root, list(_PRESENCE_SAMPLES.values()) + _BINARY_NAMED, text="bin\n")
    nonce = "cafef00dcafef00d1234"
    proc = _run_wrapper(_wrap(root, nonce), tmp_path)
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    rel = lambda p: p[len(str(root)) + 1:]            # noqa: E731
    shipped = {rel(p): bool(d) for p, d in rows}
    expect = {r: True for r in _FETCH_SAMPLES.values()}
    expect.update({r: False for r in list(_PRESENCE_SAMPLES.values()) + _BINARY_NAMED})
    assert shipped == expect
    assert done["partial"] is False and done["root_ok"] and done["rules_ok"]

    reg = _reg()
    remote = _prepare(reg, runner=LocalBashSshRunner(tmp_path),
                      target={"transport": "ssh", "root": str(root), "target_host": "h"},
                      cred=_CRED).submit({})
    local = _prepare(reg, target={"transport": "local_path", "root": str(root)}).submit({})
    assert remote.public["by_category"] == local.public["by_category"]
    assert remote.public["findings"] == local.public["findings"]


def test_winrm_rows_for_kube_config_and_presence_only_files_are_scored():
    runner = FakeWinrmRunner([
        (r"C:\loot\home\.kube\config", b"apiVersion: v1\nusers: []\n"),
        (r"C:\loot\vault\db.kdbx", b""),                       # presence-only (empty data)
        (r"C:\loot\infra\terraform.tfstate", b'{"version": 4}'),
    ])
    result = _prepare(_reg(), runner=runner,
                      target={"transport": "winrm", "root": r"C:\loot", "target_host": "h"},
                      cred=_CRED).submit({})
    assert result.status == "complete"
    assert {"kube_config", "keepass_db", "terraform_state_or_vars"} <= set(result.public["by_category"])
    assert result.public["files_fetched"] == 2               # the kdbx was never fetched


def test_winrm_command_swaps_in_the_rule_driven_prefilter_and_keeps_the_reader():
    runner = FakeWinrmRunner([])
    _prepare(_reg(), runner=runner,
             target={"transport": "winrm", "root": r"C:\loot", "target_host": "h"},
             cred=_CRED).submit({})
    command = runner.calls[0][-1]
    cfg = runner.config()
    assert "-notin @('.txt'" not in command and "__PREFILTER__" not in command
    assert "$c.fetch" in command and "$c.pres" in command and "$c.bin" in command
    assert cfg["fetch"] == loot_rules.fetch_filename_patterns()
    assert cfg["pres"] == loot_rules.presence_filename_patterns()
    assert cfg["root"] == r"C:\loot" and cfg["nonce"]
    for needle in ("ReparsePoint", "$halt=$true", "max_total_bytes", "EnumerateFileSystemEntries"):
        assert needle in command               # onhost_search traversal/bounds untouched


# the default command HOST-FILE-SEARCH builds, hashed from the ORIGINAL (pre-hook)
# onhost_search at the base commit: the extension point must not change it by a byte.
_ONHOST_GOLDEN_SHA256 = "74cf243a579f81693acce51736c68151be03273f7ba91659e18e1b08717d25dd"


def _default_search_cmd():
    return onhost_search._search_command(
        "C:\\loot", max_depth=3, max_entries=100, max_files=10, max_bytes=1000,
        max_total_bytes=5000, deadline=30, nonce="abcdef0123456789abcdef01")


def test_onhost_search_default_command_is_byte_identical_to_before_the_hook():
    cmd = _default_search_cmd()
    assert len(cmd) == 2707
    assert hashlib.sha256(cmd.encode()).hexdigest() == _ONHOST_GOLDEN_SHA256
    assert "__PREFILTER__" not in cmd and "-notin @('.txt','.xml','.ini','.env','.config')" in cmd


def test_onhost_search_extension_point_cannot_override_core_settings():
    cmd = onhost_search._search_command(
        "C:\\loot", max_depth=3, max_entries=100, max_files=10, max_bytes=1000,
        max_total_bytes=5000, deadline=30, nonce="abcdef0123456789abcdef01",
        prefilter="      # custom", extra_settings={"root": "C:\\evil", "fetch": ["x"]})
    cfg = json.loads(base64.b64decode(
        re.search(r"FromBase64String\('([^']+)'\)", cmd).group(1)))
    assert cfg["root"] == "C:\\loot" and cfg["fetch"] == ["x"]
    assert "# custom" in cmd and "-notin @(" not in cmd


# ------------------------------------------------------------------ root-relative scoring basis
@needs_bash
def test_a_root_named_secrets_does_not_flag_every_remote_file(tmp_path):
    """The local transport scores the ROOT-RELATIVE path; the remote transports
    must too, else a root such as /srv/secrets makes every file a
    ``suggestive_name`` hit on ssh/winrm only (cross-transport divergence)."""
    root = tmp_path / "secrets-and-credentials"
    _materialise(root, ["notes.txt", "sub/readme.md"])
    reg = _reg()
    local = _prepare(reg, target={"transport": "local_path", "root": str(root)}).submit({})
    ssh = _prepare(reg, runner=LocalBashSshRunner(tmp_path),
                   target={"transport": "ssh", "root": str(root), "target_host": "h"},
                   cred=_CRED).submit({})
    winrm = _prepare(
        reg, runner=FakeWinrmRunner([(r"C:\secrets-and-credentials\notes.txt", b"hello\n")]),
        target={"transport": "winrm", "root": r"C:\secrets-and-credentials", "target_host": "h"},
        cred=_CRED).submit({})
    assert local.public["findings"] == ssh.public["findings"] == winrm.public["findings"] == 0


@needs_bash
def test_a_suggestive_root_does_not_add_a_filename_hit_to_a_SHIPPED_ssh_file(tmp_path):
    """The test above is vacuous for ssh (nothing under that root passes the
    remote prefilter, so no path is ever scored). Here the file IS shipped
    (``web.config`` is a fetch rule) under a root whose own name matches the
    ``suggestive_name`` rule: scoring on the ABSOLUTE path would add a second
    (suggestive_name) finding that the local transport never raises."""
    root = tmp_path / "secrets-and-credentials"
    _materialise(root, ["web.config"], text="<configuration/>\n")
    reg = _reg()
    local = _prepare(reg, target={"transport": "local_path", "root": str(root)}).submit({})
    ssh = _prepare(reg, runner=LocalBashSshRunner(tmp_path),
                   target={"transport": "ssh", "root": str(root), "target_host": "h"},
                   cred=_CRED).submit({})
    assert local.public["findings"] >= 1          # the file was actually scored locally
    assert ssh.public["bytes_fetched"] > 0        # ...and shipped over ssh (not vacuous)
    assert ssh.public["findings"] == local.public["findings"]


def test_relative_path_helper():
    rp = common_mod.relative_path
    assert rp("/a/b/c.env", "/a/b") == "c.env"
    assert rp("/a/b/c.env", "/a/b/") == "c.env"
    assert rp(r"C:\loot\x\.env", r"c:\LOOT") == r"x\.env"
    assert rp("/a/bc/d", "/a/b") == "/a/bc/d"          # not a path-component prefix
    assert rp("/elsewhere/f", "/a/b") == "/elsewhere/f"


def test_public_summary_reports_bytes_fetched_and_unscanned_without_secrets(tmp_path):
    root = _local_tree(tmp_path, {"secrets.ini": f"password={SENTINEL_LOCAL}\n"})
    result = _prepare(_reg(), target={"transport": "local_path", "root": str(root)}).submit({})
    assert result.public["bytes_fetched"] == len(f"password={SENTINEL_LOCAL}\n")
    assert result.public["unscanned"] == 0
    assert SENTINEL_LOCAL not in _public_blob(result)
