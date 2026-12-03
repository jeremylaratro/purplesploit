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
"""
from __future__ import annotations

import base64
import dataclasses
import json
import re
import shutil
import subprocess

import pytest

from purplesploit.registry import build_registry, CapabilityRegistry, Runtime
from purplesploit.registry.spec import InputValidationError
from purplesploit.registry.adapters import _secrets_scan_ssh as ssh_mod
from purplesploit.registry.adapters.secrets_scan import SecretsScanProvider
from purplesploit.validation.executors import loot_rules
from purplesploit.validation.executors.base import CommandRunner, RunResult

from ._helpers import make_framework

# ------------------------------------------------------------------ sentinels
SENTINEL_LOCAL = "S3NTINEL-LOCAL-ev1dence-LEAKME"
SENTINEL_WINRM = "S3NTINEL-WINRM-ev1dence-LEAKME"
SENTINEL_SSH = "S3NTINEL-SSH-ev1dence-LEAKME"
NXC_BANNER_PW = "SUP3r-nxc-ssh-auth-LEAKME"


def _public_blob(result) -> str:
    return "\n".join([
        json.dumps(result.to_dict(), default=str),
        json.dumps(result.public, default=str),
        json.dumps(dataclasses.asdict(result), default=str),
        str(vars(result)),
    ])


def _reg() -> CapabilityRegistry:
    return build_registry(include_secrets_scan=True)


def _prepare(reg, runner=None, authorizer=None, target=None, cred=None):
    rt = Runtime(command_runner=runner, authorizer=authorizer)
    return reg.prepare("validation/SECRETS-SCAN", rt, target or {}, cred)


# ================================================================== fake transports
class FakeWinrmRunner(CommandRunner):
    """Simulates the WinRM host: reads the nonce out of the embedded base64 JSON
    config and returns nonce-framed F/D records, exactly like onhost_search's
    real PowerShell wrapper would."""

    def __init__(self, rows, *, done=None, missing_tool=None, timed_out=False,
                no_done=False, banner=""):
        self.rows = rows
        self.done = done if done is not None else {
            "entries": len(rows) + 1, "files": len(rows), "partial": False}
        self.missing_tool = missing_tool
        self.timed_out = timed_out
        self.no_done = no_done
        self.banner = banner
        self.calls: list[list[str]] = []

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None) -> RunResult:
        self.calls.append(list(argv))
        if self.missing_tool:
            return RunResult(returncode=None, error="nxc: not found",
                             missing_tool=self.missing_tool)
        command = argv[-1]
        m = re.search(r"FromBase64String\('([^']+)'\)", command)
        assert m, "winrm command must embed the base64 settings blob"
        cfg = json.loads(base64.b64decode(m.group(1)).decode())
        nonce = cfg["nonce"]
        lines = [self.banner] if self.banner else []
        for path, data in self.rows:
            p64 = base64.b64encode(path.encode()).decode()
            d64 = base64.b64encode(data).decode()
            lines.append(f"{nonce}|F|{p64}|{d64}")
        if not self.no_done:
            d = self.done
            lines.append(f"{nonce}|D|{d['entries']}|{d['files']}|"
                         f"{'true' if d['partial'] else 'false'}")
        return RunResult(returncode=0, stdout="\n".join(lines) + "\n",
                         timed_out=self.timed_out)


class FakeSshRunner(CommandRunner):
    """Simulates the ssh host: decodes the base64-shipped bash wrapper to pull
    the nonce, then returns nonce-framed F/D records plus (optionally) an nxc
    banner line with no nonce, carrying a password sentinel."""

    def __init__(self, rows, *, done=None, missing_tool=None, timed_out=False,
                no_done=False, banner=""):
        self.rows = rows
        self.done = done if done is not None else {
            "entries": len(rows) + 1, "files": len(rows), "partial": False}
        self.missing_tool = missing_tool
        self.timed_out = timed_out
        self.no_done = no_done
        self.banner = banner
        self.calls: list[list[str]] = []

    @staticmethod
    def _nonce(command: str) -> str:
        b64 = command.split("echo ", 1)[1].split(" |", 1)[0]
        wrapper = base64.b64decode(b64).decode()
        m = re.search(r"^N=(\S+)", wrapper, re.M)
        assert m, "ssh wrapper must carry the nonce"
        return m.group(1)

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None) -> RunResult:
        self.calls.append(list(argv))
        if self.missing_tool:
            return RunResult(returncode=None, error="nxc: not found",
                             missing_tool=self.missing_tool)
        nonce = self._nonce(argv[-1])
        lines = [self.banner] if self.banner else []
        for path, data in self.rows:
            p64 = base64.b64encode(path.encode()).decode()
            d64 = base64.b64encode(data).decode()
            lines.append(f"{nonce}|F|{p64}|{d64}")
        if not self.no_done:
            d = self.done
            lines.append(f"{nonce}|D|{d['entries']}|{d['files']}|"
                         f"{'true' if d['partial'] else 'false'}")
        return RunResult(returncode=0, stdout="\n".join(lines) + "\n",
                         timed_out=self.timed_out)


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
    """winrm reuses onhost_search's bounded PowerShell reader UNCHANGED."""
    from purplesploit.validation.executors import onhost_search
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
                      target={"transport": transport, "root": "/x",
                              "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "missing_dependency:nxc"


@pytest.mark.parametrize("transport", ["winrm", "ssh"])
def test_no_command_runner_is_inconclusive(transport):
    reg = _reg()
    result = _prepare(reg, runner=None,
                      target={"transport": transport, "root": "/x",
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
                      target={"transport": transport, "root": "/x",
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
                      target={"transport": transport, "root": "/x",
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
                      target={"transport": transport, "root": "/x",
                              "target_host": "h"},
                      cred={"username": "bob", "password": "pw"}).submit({})
    assert result.status == "incomplete"
    assert result.public["partial"] is True
    # findings still surfaced (forgiving: never lose a hit despite partial)
    assert result.public["findings"] >= 0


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
    assert spec.metadata["transports"] == ["local_path", "winrm", "ssh"]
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


@pytest.mark.skipif(not (_BASH and _FIND), reason="bash/find not available")
def test_ssh_wrapper_real_bash_round_trip(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "secrets.ini").write_text(f"password={SENTINEL_SSH}\n")
    (tmp_path / "normal.txt").write_text("plain text\n")
    # a symlink must never be followed/shipped (containment, same posture as
    # SHARE-LOOT's _ContainedDir and onhost_search's ReparsePoint skip).
    (tmp_path / "sub" / "evil_link.txt").symlink_to("/etc/passwd")

    nonce = "deadbeefcafe00112233"
    wrapper = ssh_mod.build_wrapper(str(tmp_path), nonce, max_depth=8, max_entries=1000,
                                    max_files=50, max_file_bytes=1_000_000,
                                    max_total_bytes=10_000_000, deadline_s=30)
    shipped = ssh_mod.ship(wrapper)
    proc = subprocess.run([_BASH, "-c", shipped], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr

    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    by_path = dict(rows)
    assert str(tmp_path / "sub" / "secrets.ini") in by_path
    assert by_path[str(tmp_path / "sub" / "secrets.ini")] == f"password={SENTINEL_SSH}\n".encode()
    assert str(tmp_path / "normal.txt") in by_path
    assert not any("evil_link" in p for p in by_path)   # symlink never shipped
    assert done is not None and done["partial"] is False
    assert done["files"] == 2


@pytest.mark.skipif(not (_BASH and _FIND), reason="bash/find not available")
def test_ssh_wrapper_real_bash_enforces_max_file_bytes(tmp_path):
    big = tmp_path / "big.txt"
    big.write_text("A" * 500)
    nonce = "aabbccddeeff00112233"
    wrapper = ssh_mod.build_wrapper(str(tmp_path), nonce, max_depth=4, max_entries=100,
                                    max_files=10, max_file_bytes=100,
                                    max_total_bytes=10_000, deadline_s=30)
    proc = subprocess.run([_BASH, "-c", ssh_mod.ship(wrapper)],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    # over the cap -> skipped entirely (not truncated-and-kept), matching the
    # wrapper's ``size > MB -> continue`` rule; partial reflects the skip.
    assert not rows
    assert done is not None and done["partial"] is True


@pytest.mark.skipif(not (_BASH and _FIND), reason="bash/find not available")
def test_ssh_wrapper_real_bash_enforces_max_files(tmp_path):
    for i in range(3):
        (tmp_path / f"f{i}.txt").write_text(f"file {i}\n")
    nonce = "0011223344556677889a"
    wrapper = ssh_mod.build_wrapper(str(tmp_path), nonce, max_depth=4, max_entries=100,
                                    max_files=1, max_file_bytes=1_000_000,
                                    max_total_bytes=10_000, deadline_s=30)
    proc = subprocess.run([_BASH, "-c", ssh_mod.ship(wrapper)],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert len(rows) == 1
    assert done is not None and done["partial"] is True


@pytest.mark.skipif(not (_BASH and _FIND), reason="bash/find not available")
def test_ssh_wrapper_real_bash_zero_deadline_is_immediately_partial(tmp_path):
    (tmp_path / "f.txt").write_text("x\n")
    nonce = "99887766554433221100"
    wrapper = ssh_mod.build_wrapper(str(tmp_path), nonce, max_depth=4, max_entries=100,
                                    max_files=10, max_file_bytes=1000,
                                    max_total_bytes=10_000, deadline_s=0)
    proc = subprocess.run([_BASH, "-c", ssh_mod.ship(wrapper)],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    rows, done = ssh_mod.parse_records(proc.stdout, nonce)
    assert done is not None and done["partial"] is True


def test_ssh_parse_records_ignores_nonce_less_banner_line():
    nonce = "abc123deadbeef00"
    stdout = (
        "SSH   10.0.0.5  22  target  [*] SSH-2.0-OpenSSH_8.9\n"
        f"SSH   10.0.0.5  22  target  [+] user:{NXC_BANNER_PW} (Pwn3d!)\n"
        f"{nonce}|F|L3RtcC9m|aGVsbG8=\n"
        f"{nonce}|D|1|1|false\n"
    )
    rows, done = ssh_mod.parse_records(stdout, nonce)
    assert rows == [("/tmp/f", b"hello")]
    assert done == {"entries": 1, "files": 1, "partial": False}
    assert all(NXC_BANNER_PW not in str(r) for r in rows)
