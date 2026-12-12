"""S5 — vendored-aranum registry providers: secret-safety + robustness.

Covers the LOCAL-PRIVESC round-1 findings that bind the adapter:
  #2 read-only subset (grep each shipped script for write ops),
  #3 nonce-framing (nxc's own [+] auth lines never parsed as findings),
  #4 secret scrub (no raw evidence line / secret in the public envelope or the
     registry-owned findings.json; present only privately),
  #5 remote bounds (incomplete when the completion marker / a record is missing),
  #6 fail-closed root resolution (missing vendored files -> coded inconclusive).
Plus the network-enum findings-by-reference shape and the include_aranum wiring.
"""
from __future__ import annotations

import base64
import dataclasses
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from purplesploit.registry import (CapabilityRegistry, build_registry,
                                    AranumNetworkEnumProvider,
                                    AranumPrivescEnumProvider)
from purplesploit.registry.spec import Runtime
from purplesploit.registry.adapters import aranum as aranum_adapter
from purplesploit.validation.executors.base import CommandRunner, RunResult
from purplesploit.vendor import aranum as vendor

from ._helpers import make_framework


# ------------------------------------------------------------------ sentinels
SENTINEL_PRIVESC = "S3NTINEL-PRIVESC-ev1dence-LEAKME"   # inside an aranum hit line
NXC_AUTH_PW = "SUP3r-nxc-auth-LEAKME"                   # inside nxc's own [+] banner
NET_PASSWORD = "N3tEnum-P@ss-LEAKME"                    # network-enum -p secret


class _TwoStageOkRunner:
    """Stands in for ``SubprocessRunner`` for the live default-runner path: records
    every stage command in ``captured['cmds']`` and, on the report stage, writes a
    ``findings.json`` into the ``-o`` dir so the two-stage success path (enum ->
    report -> findings.json verified) completes. Both stages return rc 0."""

    def __init__(self, captured, *, enum_rc=0, report_rc=0, enum=None, report=None,
                 write_findings=True):
        self._cap = captured
        self._enum_rc, self._report_rc = enum_rc, report_rc
        self._enum, self._report = enum, report
        self._write = write_findings

    def run(self, cmd, **kwargs):
        cmd = list(cmd)
        self._cap.setdefault("cmds", []).append(cmd)
        is_report = any("report.py" in str(c) for c in cmd) or "report" in cmd
        if is_report:
            if self._report is not None:
                return self._report
            if self._write:
                out = Path(cmd[-1])
                out.mkdir(parents=True, exist_ok=True)
                (out / "findings.json").write_text("[]")
            return SimpleNamespace(returncode=self._report_rc, missing_tool=False,
                                   timed_out=False, error=None, stdout="", stderr="")
        if self._enum is not None:
            return self._enum
        return SimpleNamespace(returncode=self._enum_rc, missing_tool=False,
                               timed_out=False, error=None, stdout="", stderr="")


# ------------------------------------------------------------------ fixture output
# Realistic captured aranum stdout per Linux subset script (sections + markers).
_LINUX_OUTPUTS = {
    "sudo-enum.sh": (
        "=== sudo version ===\n"
        "Sudo version 1.9.15\n"
        "=== Flags ===\n"
        "[!!] CVE-2023-22809 (sudoedit env-var escape) candidate\n"
        "[+] NOPASSWD entry: (ALL) NOPASSWD: /usr/bin/vim\n"
    ),
    "suid-gtfobins.sh": (
        "=== SUID binaries ===\n"
        "[+] /usr/bin/find (GTFOBins: shell)\n"
        "[!] /usr/bin/custom-suid (unknown, review)\n"
    ),
    "writable-files.sh": (
        "=== World-writable files ===\n"
        "[+] WRITABLE: /etc/passwd\n"
    ),
    "cron-enum.sh": (
        "=== Cron jobs ===\n"
        "[+] /etc/cron.d/backup runs /opt/backup.sh (writable)\n"
    ),
    "capabilities-enum.sh": (
        "=== File capabilities ===\n"
        "[!] /usr/bin/python3.11 = cap_setuid+ep\n"
    ),
    # host-posture carries a SECRET in a [!] evidence line.
    "host-posture.sh": (
        "=== Stored credentials ===\n"
        f"[!] DefaultPassword = {SENTINEL_PRIVESC}\n"
        "MARKER: /home/user/.aws/credentials - aws key present\n"
    ),
}
# info=5 ([+]x4 + MARKER), warn=3 ([!] suid, caps, host-posture), critical=1 ([!!])
_EXPECTED_VECTORS = 9
_EXPECTED_SEVERITY = {"info": 5, "warn": 3, "critical": 1}


class FakeNxcRunner(CommandRunner):
    """Simulates the remote host: reads the nonce out of the shipped wrapper and
    returns nonce-framed records with canned per-script output, PLUS an nxc banner
    [+] line (carrying a password) that must be ignored because it lacks the nonce.
    """

    def __init__(self, outputs, *, include_done=True, drop=(), timed_out=False,
                 missing_tool=None, rc=None, trunc=None, done_trunc=False):
        self.outputs = outputs
        self.include_done = include_done
        self.drop = set(drop)
        self.timed_out = timed_out
        self.missing_tool = missing_tool
        self.rc = rc or {}            # {script_name: non-zero rc}
        self.trunc = trunc or {}      # {script_name: True -> remote truncation flag}
        self.done_trunc = done_trunc
        self.calls: list[list[str]] = []

    @staticmethod
    def _nonce(command: str) -> str:
        m = re.search(r"\$N='([0-9a-f]{24})'", command)      # windows PS wrapper
        if m:
            return m.group(1)
        mm = re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d", command)  # linux base64-shipped
        if mm:
            dec = base64.b64decode(mm.group(1)).decode("utf-8", "replace")
            m2 = re.search(r"N=([0-9a-f]{24})", dec)
            if m2:
                return m2.group(1)
        m3 = re.search(r"N=([0-9a-f]{24})", command)
        assert m3, "wrapper must carry the nonce"
        return m3.group(1)

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None) -> RunResult:
        self.calls.append(list(argv))
        if self.missing_tool:
            return RunResult(returncode=None, error="nxc: not found",
                             missing_tool=self.missing_tool)
        nonce = self._nonce(argv[-1])
        # nxc's own banner + auth line (carries the password) -- NOT nonce-framed.
        lines = [
            "SSH         10.0.0.5     22     target",
            f"SSH         10.0.0.5     22     [+] svc:{NXC_AUTH_PW} (Pwn3d!)",
        ]
        count = 0
        for name, out in self.outputs.items():
            if name in self.drop:
                continue
            b64 = base64.b64encode(out.encode("utf-8")).decode("ascii")
            rc = self.rc.get(name, 0)
            trunc = "true" if self.trunc.get(name) else "false"
            # 5-field record: nonce|name|rc|trunc|b64
            lines.append(f"{nonce}|{name}|{rc}|{trunc}|{b64}")
            count += 1
        if self.include_done:
            lines.append(f"{nonce}|__DONE__|{count}|{'true' if self.done_trunc else 'false'}")
        return RunResult(returncode=0, stdout="\n".join(lines) + "\n",
                         timed_out=self.timed_out)


def _runtime(runner=None, output_dir=None, authorizer=None) -> Runtime:
    return Runtime(command_runner=runner, output_dir=output_dir, authorizer=authorizer)


def _public_blob(result) -> str:
    return "\n".join([
        json.dumps(result.to_dict(), default=str),
        json.dumps(result.public, default=str),
        json.dumps(dataclasses.asdict(result), default=str),
        str(vars(result)),
    ])


def _prepare_privesc(runner, tmp_path, authorizer=None, os_name="linux"):
    reg = CapabilityRegistry()
    reg.register(AranumPrivescEnumProvider())
    rt = _runtime(runner=runner, output_dir=tmp_path, authorizer=authorizer)
    return reg.prepare("aranum/privesc-enum", rt,
                       {"host": "10.0.0.5"},
                       {"username": "svc", "password": "op-pw"}), rt, \
        {"privesc_os": os_name}


# ==================================================================== parse/vectors
def test_privesc_parses_captured_fixture_into_coded_vectors(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)

    assert result.status == "complete"
    pub = result.public
    assert pub["os"] == "linux"
    assert pub["checks_run"] == len(_LINUX_OUTPUTS) == pub["checks_expected"]
    assert pub["vectors_found"] == _EXPECTED_VECTORS
    assert pub["severity_counts"] == _EXPECTED_SEVERITY
    assert pub["partial"] is False and pub["truncated"] is False
    assert pub["target_host"] == "10.0.0.5"
    # registry-owned findings path, coded vectors only.
    ref = pub["findings_ref"]
    assert ref and ref.endswith("findings.json")
    doc = json.loads(open(ref).read())
    assert doc["vectors_found"] == _EXPECTED_VECTORS
    for v in doc["vectors"]:
        assert set(v) == {"vector_id", "script", "section", "severity"}
        assert re.fullmatch(r"[0-9a-f]{12}", v["vector_id"])
        assert v["severity"] in {"info", "warn", "critical"}


# ==================================================================== #4 secret scrub
def test_privesc_secret_absent_from_public_present_in_private(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)

    blob = _public_blob(result)
    # the aranum evidence secret and nxc's own auth password are BOTH absent public
    assert SENTINEL_PRIVESC not in blob
    assert NXC_AUTH_PW not in blob
    # and absent from the registry-owned findings.json on disk
    on_disk = open(result.public["findings_ref"]).read()
    assert SENTINEL_PRIVESC not in on_disk and NXC_AUTH_PW not in on_disk
    # present PRIVATELY -> absence is meaningful (non-vacuous)
    priv = json.dumps(result.private, default=str)
    assert SENTINEL_PRIVESC in priv          # raw aranum evidence kept private
    assert NXC_AUTH_PW in priv               # full nxc stdout kept private


def test_privesc_naive_projection_would_leak_proving_boundary(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    # the raw record a naive adapter would surface DOES contain the secret...
    assert SENTINEL_PRIVESC in json.dumps(result.private["raw_records"], default=str)
    # ...the real public envelope does not.
    assert SENTINEL_PRIVESC not in json.dumps(result.to_dict(), default=str)


# ==================================================================== #3 nonce framing
def test_privesc_nonce_framing_ignores_nxc_banner(tmp_path):
    # Drop every framed record but keep the done marker: nxc's [+] banner line is
    # still present, yet 0 vectors are parsed from it.
    runner = FakeNxcRunner(_LINUX_OUTPUTS, drop=tuple(_LINUX_OUTPUTS))
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.public["vectors_found"] == 0          # banner [+] not a finding
    assert NXC_AUTH_PW not in _public_blob(result)


# ==================================================================== #5 remote bounds
def test_privesc_missing_completion_marker_is_incomplete(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, include_done=False)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["partial"] is True
    assert result.public["error_code"] == "no_completion_marker"
    # findings are still reported (forgiving: never lose a hit)
    assert result.public["vectors_found"] == _EXPECTED_VECTORS


def test_privesc_missing_record_is_incomplete(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, drop=("host-posture.sh",))
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["checks_run"] == len(_LINUX_OUTPUTS) - 1
    assert result.public["error_code"] == "incomplete"


def test_privesc_timeout_is_incomplete(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, timed_out=True)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["error_code"] == "timeout"


# ==================================================================== #6 fail-closed
def test_privesc_missing_vendor_files_is_inconclusive(tmp_path, monkeypatch):
    # Simulate a vendored tree whose subset files are absent: coded inconclusive,
    # never a crash, never a false success.
    monkeypatch.setattr(aranum_adapter._vendor, "resource_exists",
                        lambda *p: False)
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "aranum_standalones_unavailable"


def test_privesc_no_runner_is_inconclusive(tmp_path):
    prepared, _, inp = _prepare_privesc(None, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "no_command_runner"


def test_privesc_unsupported_os_rejected_by_schema(tmp_path):
    # privesc_os is choice-constrained, so an out-of-set OS is rejected at submit
    # (the internal unsupported_os guard is belt-and-suspenders behind it).
    from purplesploit.registry.spec import InputValidationError
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, _ = _prepare_privesc(runner, tmp_path)
    with pytest.raises(InputValidationError):
        prepared.submit({"privesc_os": "solaris"})


def test_privesc_missing_dependency_nxc_is_inconclusive(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, missing_tool="nxc")
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "missing_dependency:nxc"


# ==================================================================== gating
def test_privesc_gate_denied_is_incomplete(tmp_path):
    class DenyAll:
        def authorize(self, op, detail):
            return "denied"
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, inp = _prepare_privesc(runner, tmp_path, authorizer=DenyAll())
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["error_code"] == "gate_denied"
    assert runner.calls == []            # fail-closed: transport never ran


# ================================================= #2 read-only subset (SHA-256 pin)
def test_privesc_subset_matches_pinned_sha256():
    """MEDIUM (review 2): the read-only guarantee is enforced by pinning the EXACT
    audited bytes, not a leaky write-op denylist. Any content change (re-sync or
    tamper) breaks the pin and forces an explicit re-audit."""
    import hashlib
    pins = aranum_adapter.PRIVESC_SUBSET_SHA256
    # every shipped subset file has a pin, and its bytes match
    shipped = {(osn, rel[-1]) for osn in ("linux", "windows")
               for rel in aranum_adapter.privesc_subset_resources(osn)}
    assert shipped == set(pins), f"subset/pin mismatch: {shipped ^ set(pins)}"
    for (osn, name), want in pins.items():
        data = vendor.resource("standalones", osn, name).read_bytes()
        got = hashlib.sha256(data).hexdigest()
        assert got == want, f"{osn}/{name} sha256 changed ({got}) -> re-audit required"


# ================================================= BLOCKER: section-header free text
def test_section_header_secret_cannot_reach_public_or_findings(tmp_path):
    """A hostile remote can emit a VALID nonce-framed section like `=== <NT hash> ===`.
    The nonce does NOT authenticate the frame producer, so provider free text must
    not reach the public artifact: the header maps to the fixed `unknown` code and
    the vector id never derives from it."""
    NT = "aad3b435b51404eeaad3b435b51404ee:S3CRET-NTHASH-IN-SECTION-LEAKME"
    PW = "S3CRET-PW-IN-EVIDENCE-LEAKME"
    outputs = dict(_LINUX_OUTPUTS)
    # overwrite host-posture with an attacker-shaped, VALID framed output
    outputs["host-posture.sh"] = (
        f"=== {NT} ===\n"
        f"[!] DefaultPassword = {PW}\n"
    )
    runner = FakeNxcRunner(outputs)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)

    blob = _public_blob(result)
    assert NT not in blob and PW not in blob          # neither reaches public envelope
    on_disk = open(result.public["findings_ref"]).read()
    assert NT not in on_disk and PW not in on_disk    # nor the registry-owned findings.json
    # the vector from that framed line carries the FIXED 'unknown' section code
    doc = json.loads(on_disk)
    hp = [v for v in doc["vectors"] if v["script"] == "host-posture.sh"]
    assert hp and all(v["section"] == "unknown" for v in hp)
    assert all(NT not in v["vector_id"] and PW not in v["vector_id"] for v in hp)
    # present only privately
    assert NT in json.dumps(result.private, default=str)
    assert PW in json.dumps(result.private, default=str)


# ================================================= HIGH: completeness from rc/trunc
def test_privesc_truncated_record_is_incomplete(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, trunc={"host-posture.sh": True})
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["truncated"] is True
    assert result.public["error_code"] == "truncated"


def test_privesc_nonzero_record_rc_is_incomplete(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, rc={"cron-enum.sh": 124})
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["error_code"] == "script_error"
    # vectors still surfaced (forgiving)
    assert result.public["vectors_found"] == _EXPECTED_VECTORS


def test_privesc_done_truncated_flag_is_incomplete(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS, done_trunc=True)
    prepared, _, inp = _prepare_privesc(runner, tmp_path)
    result = prepared.submit(inp)
    assert result.status == "incomplete"
    assert result.public["truncated"] is True


# ================================================= HIGH: Linux wrapper really bounds
def test_linux_wrapper_enforces_bounds_and_captures_script_rc(tmp_path):
    """Run the generated bash wrapper against tiny fake scripts and prove the
    remote bounds actually fire: a normal script -> rc 0, untruncated; a flooding
    script -> truncated; a hanging script -> killed at the deadline (rc 124)."""
    import shutil
    import subprocess
    if not (shutil.which("bash") and shutil.which("timeout") and shutil.which("base64")):
        pytest.skip("bash/timeout/base64 unavailable")
    scripts = {
        "ok.sh": base64.b64encode(b"echo '=== s ==='; echo '[+] ok'").decode(),
        "flood.sh": base64.b64encode(b"yes FLOODFLOODFLOOD | head -c 999999").decode(),
        "hang.sh": base64.b64encode(b"sleep 30").decode(),
    }
    nonce = "a" * 24
    wrapper = aranum_adapter._linux_wrapper(
        scripts, nonce, per_deadline=2, overall_deadline=8, max_bytes=200)
    assert 'export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"' in wrapper
    out = subprocess.run(["bash", "-c", wrapper], capture_output=True, text=True,
                         timeout=60)
    records, done = aranum_adapter.parse_framed(out.stdout, nonce)
    assert done is not None and done["count"] == 3
    assert records["ok.sh"]["rc"] == 0 and records["ok.sh"]["truncated"] is False
    assert "[+] ok" in records["ok.sh"]["output"]
    assert records["flood.sh"]["truncated"] is True            # byte cap fired
    assert records["hang.sh"]["rc"] == 124                     # timeout killed the child
    assert records["hang.sh"]["truncated"] is True


def test_windows_wrapper_uses_per_deadline_and_kills():
    """Structural: the Windows wrapper must actually use per_deadline and KILL the
    child on timeout (Start-Job/Wait-Job -Timeout/Stop-Job), not buffer forever."""
    w = aranum_adapter._windows_wrapper(
        {"Get-TokenPrivileges.ps1": "QQ=="}, "b" * 24,
        per_deadline=30, overall_deadline=120, max_bytes=65536)
    for token in ("$PD=30", "Start-Job", "Wait-Job", "-Timeout", "Stop-Job",
                  "Math]::Min($PD", "$script:N", "GzipStream"):
        assert token in w, f"windows wrapper missing {token!r}"
    assert "function Emit($n," not in w


# ==================================================================== windows transport
def test_privesc_windows_uses_winrm_X(tmp_path):
    win_outputs = {
        "Get-ADCSMisconfig.ps1": "=== ADCS ===\n[!] ESC1 template vulnerable\n",
        "Get-AlwaysInstallElevated.ps1": "=== MSI ===\n[+] AlwaysInstallElevated set\n",
        "Get-ScheduledTasks.ps1": "=== Tasks ===\n",
        "Get-ServiceMisconfig.ps1": "=== Services ===\n[!] weak ACL on svc\n",
        "Get-TokenPrivileges.ps1": "=== Privs ===\n[+] SeImpersonatePrivilege\n",
        "Get-NamedPipes.ps1": "=== Pipes ===\n",
        "Get-PetitPotamSignals.ps1": "=== Coercion ===\n",
        "Get-PrintNightmare.ps1": "=== Print ===\n",
    }
    runner = FakeNxcRunner(win_outputs)
    reg = CapabilityRegistry()
    reg.register(AranumPrivescEnumProvider())
    rt = _runtime(runner=runner, output_dir=tmp_path)
    prepared = reg.prepare("aranum/privesc-enum", rt, {"host": "dc01"},
                           {"username": "admin", "password": "pw", "domain": "lab.local"})
    result = prepared.submit({"privesc_os": "windows"})
    assert result.status == "complete"
    argv = runner.calls[0]
    assert argv[:3] == ["nxc", "winrm", "dc01"]
    assert "-X" in argv and "-d" in argv
    assert result.public["vectors_found"] >= 4


def test_privesc_host_scoped_local_credential_uses_winrm_local_auth(tmp_path):
    runner = FakeNxcRunner({
        name: "=== clean ===\n" for name in aranum_adapter._PRIVESC_SUBSET["windows"]
    })
    reg = CapabilityRegistry()
    reg.register(AranumPrivescEnumProvider())
    prepared = reg.prepare(
        "aranum/privesc-enum", _runtime(runner=runner, output_dir=tmp_path),
        {"host": "member01"},
        {"username": "local-admin", "password": "pw", "auth_scope": "local",
         "local_auth_host": "member01"},
    )

    result = prepared.submit({"transport": "winrm", "privesc_os": "windows"})

    assert result.status == "complete"
    argv = runner.calls[0]
    assert argv[:4] == ["nxc", "winrm", "member01", "--local-auth"]
    assert "-d" not in argv


def test_privesc_smbexec_uses_real_impacket_and_captures_exact_audit(tmp_path):
    win_outputs = {
        name: "[+] exact evidence for " + name
        for name in aranum_adapter._PRIVESC_SUBSET["windows"]
    }

    class FakeImpacketSmbexec:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None,
                stdin=None):
            self.calls.append((list(argv), input_data))
            assert Path(argv[0]).name in {"impacket-smbexec", "smbexec.py"}
            assert argv[1:3] == ["-shell-type", "powershell"]
            assert input_data and input_data.endswith("\nexit\n")
            assert "PSSTAGE" in input_data and "Remove-Item" in input_data
            assert max(map(len, input_data.splitlines())) < 2500
            nonce = re.search(r"\$N='([0-9a-f]{24})'", input_data).group(1)
            lines = []
            emitted = 0
            for name, output in win_outputs.items():
                if name not in input_data:
                    continue
                encoded = base64.b64encode(output.encode()).decode()
                lines.append(f"{nonce}|{name}|0|false|{encoded}")
                emitted += 1
            lines.append(f"{nonce}|__DONE__|{emitted}|false")
            return RunResult(0, stdout="\n".join(lines))

    runner = FakeImpacketSmbexec()
    reg = CapabilityRegistry()
    reg.register(AranumPrivescEnumProvider())
    prepared = reg.prepare(
        "aranum/privesc-enum", _runtime(runner=runner, output_dir=tmp_path),
        {"host": "srv02"}, {"username": "vagrant", "password": "vagrant"},
    )
    result = prepared.submit({"transport": "smbexec"})

    assert result.status == "complete"
    assert result.public["transport"] == "smbexec"
    assert len(runner.calls) == len(win_outputs)
    argv, _ = runner.calls[0]
    assert argv[-1] == "vagrant:vagrant@srv02"
    evidence_ref = Path(result.public["evidence_ref"])
    assert evidence_ref.stat().st_mode & 0o777 == 0o600
    evidence = json.loads(evidence_ref.read_text())
    assert evidence["transport_tool"] in {"impacket-smbexec", "smbexec.py"}
    assert len(evidence["checks"]) == len(win_outputs)
    assert all(item["command"] and item["evidence"] for item in evidence["checks"])
    assert all(item["technique_id"].startswith("T") for item in evidence["checks"])
    public_findings = Path(result.public["findings_ref"]).read_text()
    assert "exact evidence" not in public_findings
    assert "command_sha256" in public_findings and "evidence_sha256" in public_findings


def test_privesc_smbexec_retries_when_success_exit_has_no_nonce_frame(tmp_path):
    class TransientOutputRunner(CommandRunner):
        def __init__(self):
            self.calls = 0

        def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None,
                stdin=None):
            self.calls += 1
            if self.calls == 1:
                return RunResult(0, stdout="STATUS_OBJECT_NAME_NOT_FOUND")
            nonce = re.search(r"\$N='([0-9a-f]{24})'", input_data).group(1)
            name = next(name for name in aranum_adapter._PRIVESC_SUBSET["windows"]
                        if name in input_data)
            evidence = base64.b64encode(f"[+] {name} complete".encode()).decode()
            return RunResult(0, stdout=f"{nonce}|{name}|0|false|{evidence}\n")

    runner = TransientOutputRunner()
    prepared = AranumPrivescEnumProvider().prepare(
        _runtime(runner=runner, output_dir=tmp_path), {"host": "srv02"},
        {"username": "vagrant", "password": "vagrant"},
    )
    result = prepared.submit({"transport": "smbexec", "privesc_os": "windows"})
    assert result.status == "complete"
    assert result.public["checks_run"] == result.public["checks_expected"] == 8
    assert runner.calls == 9


def test_privesc_inline_username_password_are_consumed(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    reg = CapabilityRegistry()
    reg.register(AranumPrivescEnumProvider())
    prepared = reg.prepare("aranum/privesc-enum",
                           _runtime(runner=runner, output_dir=tmp_path),
                           {"host": "10.0.0.5"}, {})
    result = prepared.submit({"transport": "ssh", "username": "inline-user",
                              "password": "inline-password"})
    assert result.status == "complete"
    assert "inline-user" in runner.calls[0]
    assert "inline-password" in runner.calls[0]


def test_privesc_rejects_transport_os_conflict_before_execution(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    prepared, _, _ = _prepare_privesc(runner, tmp_path)
    result = prepared.submit({"transport": "ssh", "privesc_os": "windows"})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "transport_os_conflict"
    assert runner.calls == []


# ==================================================================== network-enum
def test_network_enum_findings_by_reference(tmp_path):
    captured = {}

    def fake_aranum(argv):
        captured["argv"] = list(argv)
        return {"summary": "4 hosts", "path": "/attacker/controlled/findings.json"}

    reg = CapabilityRegistry()
    reg.register(AranumNetworkEnumProvider())
    rt = Runtime(aranum_runner=fake_aranum, output_dir=tmp_path)
    spec = reg.describe("aranum/network-enum")
    assert spec.surface_kind == "aranum"
    assert spec.metadata["result_shape"] == "findings_by_reference"
    prepared = reg.prepare("aranum/network-enum", rt,
                           {"nmap_input": "scan.xml", "output_dir": str(tmp_path)},
                           {"password": NET_PASSWORD})
    result = prepared.submit({})
    assert result.status == "complete"
    assert result.surface_kind == "aranum"
    # findings path is REGISTRY-owned (derived from output_dir), not runner-returned
    assert str(tmp_path) in result.public["findings_ref"]
    assert "/attacker/controlled/" not in result.public["findings_ref"]
    # the -p password is in the PRIVATE argv only, never public
    assert NET_PASSWORD not in _public_blob(result)
    assert NET_PASSWORD in json.dumps(result.private, default=str)
    assert captured["argv"][0:2] == ["aranum", "run"]


def test_network_enum_runs_live_with_default_runner(tmp_path, monkeypatch):
    # No aranum_runner injected (the stock CLI/TUI/web case): network-enum must now
    # RUN via the default vendored-orchestrator runner (ran:true), not return a stub.
    captured = {}

    monkeypatch.setattr(aranum_adapter, "SubprocessRunner",
                        lambda *a, **k: _TwoStageOkRunner(captured))
    monkeypatch.setattr(aranum_adapter.shutil, "which", lambda name: None)  # no installed CLI

    reg = CapabilityRegistry()
    reg.register(AranumNetworkEnumProvider())
    rt = Runtime(output_dir=tmp_path)                 # <-- NO aranum_runner
    result = reg.prepare("aranum/network-enum", rt,
                         {"nmap_input": "scan.xml", "output_dir": str(tmp_path)},
                         {"password": NET_PASSWORD}).submit({})
    assert result.status == "complete" and result.public["ran"] is True
    enum_cmd = captured["cmds"][0]
    # drove the VENDORED orchestrator: bash <...auto-enum.sh> -i scan.xml ...
    assert enum_cmd[0] == "bash" and enum_cmd[1].endswith("auto-enum.sh")
    assert "-i" in enum_cmd and "scan.xml" in enum_cmd
    # the report STAGE ran too (findings.json is produced by report.py, not auto-enum)
    assert any("report.py" in str(c) for c in captured["cmds"][1])
    assert Path(result.public["findings_ref"]).is_file()
    # the -p password reached the real argv but never the public envelope
    assert NET_PASSWORD not in _public_blob(result)


def test_network_enum_missing_orchestrator_is_inconclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(aranum_adapter._vendor, "resource_exists", lambda *p: False)
    reg = CapabilityRegistry()
    reg.register(AranumNetworkEnumProvider())
    rt = Runtime(aranum_runner=lambda argv: {}, output_dir=tmp_path)
    result = reg.prepare("aranum/network-enum", rt,
                         {"nmap_input": "s.xml"}).submit({})
    assert result.status == "inconclusive"
    assert result.public["error_code"] == "aranum_orchestrator_unavailable"


# ========================================== manifest-driven generated dispatcher capabilities
def test_generated_dispatcher_capabilities_match_manifest(tmp_path):
    import json as _json
    from purplesploit.registry.adapters.aranum import _generated_dispatcher_providers, _vendor
    manifest = _json.loads(Path(_vendor.resource(
        "aranumtoolkit", "network", "dispatchers.json")).read_text())
    expected = {d["name"] for d in manifest["dispatchers"]}
    provs = _generated_dispatcher_providers()
    ids = {p.id for p in provs}
    # one generated capability per dispatcher, id aranum/enum/<name>
    assert ids == {f"aranum/enum/{n}" for n in expected}
    assert len(provs) == len(expected)


def test_generated_spec_carries_service_metadata():
    from purplesploit.registry.adapters.aranum import _generated_dispatcher_providers
    smb = next(p for p in _generated_dispatcher_providers() if p.id == "aranum/enum/smb")
    m = smb.describe().metadata
    assert m["service"] == "smb" and m["dispatcher"] == "enum-smb.sh"
    assert m["read_only"] is True and m["mutating"] is False
    assert "risk" in m and "requires_auth" in m and "requires_opt_in" in m
    assert m["generated_from"] == "dispatchers.json+service-metadata.json"


def test_generated_capability_runs_scoped_to_one_service(tmp_path, monkeypatch):
    # A generated capability must actually RUN, scoped to its service via --only.
    from purplesploit.registry.adapters import aranum as aranum_adapter
    captured = {}

    monkeypatch.setattr(aranum_adapter, "SubprocessRunner",
                        lambda *a, **k: _TwoStageOkRunner(captured))
    monkeypatch.setattr(aranum_adapter.shutil, "which", lambda name: None)

    reg = CapabilityRegistry()
    for p in aranum_adapter._generated_dispatcher_providers():
        reg.register(p)
    result = reg.prepare("aranum/enum/redis", Runtime(output_dir=tmp_path),
                         {"nmap_input": "scan.xml", "output_dir": str(tmp_path)}).submit({})
    assert result.status == "complete" and result.public["ran"] is True
    enum_cmd = captured["cmds"][0]
    assert "--only" in enum_cmd and "redis" in enum_cmd


def test_generation_is_forgiving_on_bad_manifest(monkeypatch):
    from purplesploit.registry.adapters import aranum as aranum_adapter
    monkeypatch.setattr(aranum_adapter._vendor, "resource", lambda *p: "/does/not/exist.json")
    assert aranum_adapter._generated_dispatcher_providers() == []


def test_register_aranum_includes_generated(tmp_path):
    from purplesploit.registry.loader import register_aranum
    reg = CapabilityRegistry()
    n = register_aranum(reg)
    enum_ids = [i for i in reg.ids() if i.startswith("aranum/enum/")]
    assert n == 2 + len(enum_ids) and len(enum_ids) >= 80
    assert "aranum/network-enum" in reg and "aranum/privesc-enum" in reg


# ==================================================================== wiring
def test_build_registry_include_aranum_registers_both(tmp_path):
    fw = make_framework(tmp_path)
    reg = build_registry(framework=fw, discover=False, include_aranum=True)
    assert "aranum/network-enum" in reg
    assert "aranum/privesc-enum" in reg
    # default build has no aranum surface (unchanged S1 contract)
    reg0 = build_registry(framework=fw, discover=False)
    assert reg0.surfaces().get("aranum", 0) == 0


def test_privesc_secret_param_default_suppressed(tmp_path):
    runner = FakeNxcRunner(_LINUX_OUTPUTS)
    reg = CapabilityRegistry()
    reg.register(AranumPrivescEnumProvider())
    rt = _runtime(runner=runner, output_dir=tmp_path)
    prepared = reg.prepare("aranum/privesc-enum", rt, {"host": "10.0.0.5"},
                           {"username": "svc", "password": "s3cr3t-pw", "nt_hash": "aad3b..."})
    blob = json.dumps(prepared.schema_dicts()) + json.dumps(prepared.defaults(), default=str)
    assert "s3cr3t-pw" not in blob and "aad3b" not in blob
    pw = next(p for p in prepared.schema() if p.name == "password")
    assert pw.secret is True and pw.default is None and pw.resolved is True


# ============================ round-1 HIGH #1: failed run must not report "complete"
def _run_default_network_enum(tmp_path, monkeypatch, runner_obj):
    monkeypatch.setattr(aranum_adapter, "SubprocessRunner", lambda *a, **k: runner_obj)
    monkeypatch.setattr(aranum_adapter.shutil, "which", lambda name: None)
    reg = CapabilityRegistry()
    reg.register(AranumNetworkEnumProvider())
    return reg.prepare("aranum/network-enum", Runtime(output_dir=tmp_path),
                       {"nmap_input": "scan.xml", "output_dir": str(tmp_path)},
                       {"password": NET_PASSWORD}).submit({})


def test_default_runner_nonzero_enum_is_error_not_complete(tmp_path, monkeypatch):
    # enum exits with a hard-fail code (2, not the tolerated 0/4) -> error, not complete.
    cap = {}
    runner = _TwoStageOkRunner(cap, enum_rc=2)
    result = _run_default_network_enum(tmp_path, monkeypatch, runner)
    assert result.status == "error" and result.public["ran"] is True
    # the specific coded reason surfaces (ProviderError is a RegistryError, passed
    # through provider_guard unchanged) -- a static, secret-free constant.
    assert result.public["error_code"] == "aranum_enum_failed"
    # it never reached the report stage
    assert not any("report.py" in str(c) for cmd in cap.get("cmds", []) for c in cmd)
    assert NET_PASSWORD not in _public_blob(result)


def test_default_runner_enum_exit4_is_incomplete_not_complete(tmp_path, monkeypatch):
    # exit 4 == >=1 dispatcher failed (for a single --only run, THE requested service).
    # It ran and findings are preserved by reference, but we must NOT claim "complete"
    # (round-2 HIGH A). It is also not a hard error -- it is "incomplete".
    cap = {}
    result = _run_default_network_enum(tmp_path, monkeypatch, _TwoStageOkRunner(cap, enum_rc=4))
    assert result.status == "incomplete" and result.public["ran"] is True
    assert Path(result.public["findings_ref"]).is_file()   # findings still referenced


def test_default_runner_report_nonzero_is_incomplete(tmp_path, monkeypatch):
    # enum fully OK (0) but report returns a tolerated-but-nonzero code (1) -> partial.
    cap = {}
    result = _run_default_network_enum(tmp_path, monkeypatch, _TwoStageOkRunner(cap, report_rc=1))
    assert result.status == "incomplete" and result.public["ran"] is True


def test_default_runner_timeout_is_error_not_complete(tmp_path, monkeypatch):
    cap = {}
    timed = SimpleNamespace(returncode=None, missing_tool=False, timed_out=True,
                            error=None, stdout="", stderr="")
    runner = _TwoStageOkRunner(cap, enum=timed)
    result = _run_default_network_enum(tmp_path, monkeypatch, runner)
    assert result.status == "error" and result.public["ran"] is True


def test_default_runner_launch_error_is_error_not_complete(tmp_path, monkeypatch):
    cap = {}
    launch = SimpleNamespace(returncode=None, missing_tool=False, timed_out=False,
                             error="bash: permission denied", stdout="", stderr="")
    runner = _TwoStageOkRunner(cap, enum=launch)
    result = _run_default_network_enum(tmp_path, monkeypatch, runner)
    assert result.status == "error" and result.public["ran"] is True


# ========================== round-1 HIGH #3: findings_ref must point at a real file
def test_default_runner_report_failure_is_error(tmp_path, monkeypatch):
    # enum OK, but the report stage hard-fails (rc 2) -> no findings.json -> error.
    cap = {}
    bad_report = SimpleNamespace(returncode=2, missing_tool=False, timed_out=False,
                                 error=None, stdout="", stderr="")
    runner = _TwoStageOkRunner(cap, report=bad_report)
    result = _run_default_network_enum(tmp_path, monkeypatch, runner)
    assert result.status == "error" and result.public["ran"] is True


def test_default_runner_missing_findings_json_is_error(tmp_path, monkeypatch):
    # both stages "succeed" but findings.json was never written -> not a false complete.
    cap = {}
    runner = _TwoStageOkRunner(cap, write_findings=False)
    result = _run_default_network_enum(tmp_path, monkeypatch, runner)
    assert result.status == "error" and result.public["ran"] is True


def test_default_runner_success_produces_findings_file(tmp_path, monkeypatch):
    cap = {}
    result = _run_default_network_enum(tmp_path, monkeypatch, _TwoStageOkRunner(cap))
    assert result.status == "complete"
    assert Path(result.public["findings_ref"]).is_file()
    # ran both stages: enum then report
    assert any("auto-enum.sh" in str(c) for c in cap["cmds"][0])
    assert any("report.py" in str(c) for c in cap["cmds"][1])


# ====================== round-1 HIGH #2: malformed manifest must not break registry
def _point_manifests(monkeypatch, tmp_path, dispatchers_obj, services_obj):
    dj = tmp_path / "dispatchers.json"
    sm = tmp_path / "service-metadata.json"
    dj.write_text(json.dumps(dispatchers_obj))
    sm.write_text(json.dumps(services_obj))

    def _resource(*parts):
        if parts and parts[-1] == "dispatchers.json":
            return str(dj)
        if parts and parts[-1] == "service-metadata.json":
            return str(sm)
        return None

    monkeypatch.setattr(aranum_adapter._vendor, "resource", _resource)


def test_generation_tolerates_null_dispatchers(tmp_path, monkeypatch):
    # {"dispatchers": null} must not TypeError on iteration -> yields [].
    _point_manifests(monkeypatch, tmp_path, {"dispatchers": None}, {"services": {}})
    assert aranum_adapter._generated_dispatcher_providers() == []


def test_generation_tolerates_null_services(tmp_path, monkeypatch):
    # {"services": null} must not AttributeError on .get(name) -> still generates.
    _point_manifests(monkeypatch, tmp_path,
                     {"dispatchers": [{"name": "smb", "script": "enum-smb.sh"}]},
                     {"services": None, "defaults": None})
    provs = aranum_adapter._generated_dispatcher_providers()
    assert [p.id for p in provs] == ["aranum/enum/smb"]
    # and it still describes without a crash
    assert provs[0].describe().metadata["service"] == "smb"


def test_generation_dedups_int_and_str_name_collision(tmp_path, monkeypatch):
    # name 7 (int) and "7" (str) both map to id aranum/enum/7: keep one, and the whole
    # generated set must register with NO DuplicateCapability.
    _point_manifests(monkeypatch, tmp_path,
                     {"dispatchers": [{"name": 7}, {"name": "7"}, {"name": "smb"}]},
                     {"services": {}})
    provs = aranum_adapter._generated_dispatcher_providers()
    ids = [p.id for p in provs]
    assert ids.count("aranum/enum/7") == 1
    assert set(ids) == {"aranum/enum/7", "aranum/enum/smb"}
    reg = CapabilityRegistry()
    for p in provs:
        reg.register(p)        # must not raise DuplicateCapability
    assert "aranum/enum/7" in reg and "aranum/enum/smb" in reg


def test_generation_skips_nonlist_dispatchers(tmp_path, monkeypatch):
    _point_manifests(monkeypatch, tmp_path, {"dispatchers": {"not": "a list"}}, {"services": {}})
    assert aranum_adapter._generated_dispatcher_providers() == []


# ---- round-2 HIGH B: malformed per-service metadata must not crash describe() ----
def test_generated_describe_tolerates_nondict_service_meta():
    from purplesploit.registry.adapters.aranum import GeneratedAranumDispatcherProvider
    # services["smb"] == 7 (int, not a dict): must not TypeError in describe().
    p = GeneratedAranumDispatcherProvider("smb", {"name": "smb"}, 7, {})
    spec = p.describe()                                   # must not raise
    assert spec.metadata["service"] == "smb"
    assert spec.metadata["phases"] == () and spec.metadata["tool_family"] == ()


def test_generated_describe_tolerates_null_phases_and_tool_family():
    from purplesploit.registry.adapters.aranum import GeneratedAranumDispatcherProvider
    p = GeneratedAranumDispatcherProvider(
        "smb", {"name": "smb", "tool_family": None}, {"phases": None}, None)
    spec = p.describe()                                   # must not raise
    assert spec.metadata["phases"] == () and spec.metadata["tool_family"] == ()


def test_generation_malformed_metadata_does_not_break_describe_all(tmp_path, monkeypatch):
    # The whole generated catalog must survive a malformed per-service metadata value:
    # describe_all() wraps each describe() in provider_guard, so one raising provider
    # would abort the entire catalog with ProviderError("describe_failed").
    _point_manifests(monkeypatch, tmp_path,
                     {"dispatchers": [{"name": "smb", "script": "enum-smb.sh"},
                                      {"name": "redis", "script": "enum-redis.sh"}]},
                     {"services": {"smb": 7, "redis": {"phases": None}}})
    reg = CapabilityRegistry()
    for p in aranum_adapter._generated_dispatcher_providers():
        reg.register(p)
    specs = reg.describe_all()                            # must not raise
    ids = {s.id for s in specs}
    assert "aranum/enum/smb" in ids and "aranum/enum/redis" in ids
