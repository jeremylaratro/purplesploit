"""Real, secret-safe aranum capability providers (S5).

Replaces the throwaway ``aranum_spike`` with two registry capabilities backed by
the VENDORED aranum tree (``purplesploit/vendor/aranum/``), both routed through
``provider_guard`` and emitting a PUBLIC envelope that is coded status + numeric
counts + a registry-owned findings path only -- never a password, never
runner-controlled free text. The whole runner result stays private.

* ``aranum/network-enum`` -- the ``aranum run -i <nmap>`` network-enum
  orchestrator. It is ORCHESTRATION, not a leaf: ``submit`` returns a
  findings-path BY REFERENCE (S1 contract gap #1), never an inline receipt.
  Deep hybrid-discover execution is a later sprint (F/S7); S5 wires the
  secret-safe provider + the vendored resource closure.

* ``aranum/privesc-enum`` -- single-host privesc enumeration over ``nxc ssh`` /
  ``nxc winrm`` / Impacket ``smbexec``. The audited read-only
  standalone subset is base64-shipped,
  run under remote-side bounds (``timeout`` + ``head -c``), and every record is
  NONCE-FRAMED so nxc's own ``[+]`` auth lines (which may carry the password)
  are never parsed as findings. The decoded aranum output is parsed into CODED
  vector findings (opaque ids + section slug + severity + counts); raw evidence
  lines and any secret in them stay private. Binds the LOCAL-PRIVESC round-1
  review findings #2 (read-only subset), #3 (nonce framing), #4 (secret scrub /
  no raw evidence public), #5 (remote bounds), #6 (fail-closed root resolution).

All resource paths resolve through the SINGLE resolver in
``purplesploit.vendor.aranum`` (``resource`` / ``resource_exists``), so the
vendoring-static-path hazard stays in one place and a missing vendored file
folds to a coded ``inconclusive`` rather than a crash.

ACCEPTED LOCAL EXPOSURE (documented): NetExec takes the ssh/winrm password via
``-p`` / the NT hash via ``-H`` and Impacket SMBExec takes plaintext in its auth
target. Neither offers a suitable per-process env/file secret input, so while the
tool runs the secret is visible in the OPERATOR's local child-process argv. This
is a local-host exposure only -- the secret never enters the PUBLIC envelope,
findings.json, or transported evidence artifact (see ``_transport_invocation``).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import secrets
import shutil


def _write_private_0600(path, text: str) -> None:
    """Write ``text`` to ``path`` created at mode 0600 (no world/group readable
    window). Truncates an existing file and tightens its mode."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
import sys
import time
from types import SimpleNamespace
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

from ..schema import CanonicalParamSpec, SOURCE_ARANUM
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, make_job_result, provider_guard,
                    ProviderError, record_diagnostic)
from ...vendor import aranum as _vendor
from ...validation.executors.base import SubprocessRunner


# auto-enum.sh exits 4 when some dispatchers failed but output was still produced
# (aranum's own chain treats 0 and 4 as success -- aranum.py `_run_report_chain`);
# report.py exits 1 as a tolerated non-fatal (2 == unreadable out_dir -> hard fail).
_ARANUM_ENUM_OK_CODES = (0, 4)
_ARANUM_REPORT_OK_CODES = (0, 1)


def _argv_output_dir(argv: list) -> Optional[str]:
    """Return the ``-o``/``--output`` value from an ``aranum run`` argv (the dir the
    report stage writes ``findings.json`` into), or ``None`` if absent."""
    for i, tok in enumerate(argv):
        if tok in ("-o", "--output") and i + 1 < len(argv):
            return argv[i + 1]
    return None


def _raise_on_stage_failure(result, stage: str, ok_codes, *, unrunnable: str) -> None:
    """Map a non-success ``SubprocessRunner`` result for one pipeline stage to a
    coded :class:`ProviderError` so the capability folds to an *error* envelope
    rather than a false ``complete`` (round-1 HIGH #1). A missing interpreter,
    a launch/OSError, a timeout, or a non-OK exit code are all failures -- only an
    OK exit returns normally."""
    if getattr(result, "missing_tool", False):
        raise ProviderError(unrunnable)            # interpreter absent -> never ran
    if getattr(result, "error", None):
        raise ProviderError(f"aranum_{stage}_launch_error")
    if getattr(result, "timed_out", False):
        raise ProviderError(f"aranum_{stage}_timeout")
    if getattr(result, "returncode", None) not in ok_codes:
        raise ProviderError(f"aranum_{stage}_failed")


def _default_aranum_runner(argv: list) -> dict:
    """Default network-enum runner used when no ``runtime.aranum_runner`` is injected
    (i.e. on the stock CLI/TUI/web surfaces), so enumeration actually RUNS instead of
    returning a ``ran:false`` stub.

    ``argv`` is ``["aranum", "run", "-i", ...]``. ``aranum run`` is literally
    ``bash auto-enum.sh ...`` upstream -- which produces the raw enum tree only, NOT
    the advertised ``findings.json`` (``report.py`` does, upstream lines 971-974). So
    this runner drives BOTH stages against the ``-o`` dir -- the **vendored**
    orchestrator + reporter (self-contained; uses the vendored aranum version), or the
    installed ``aranum`` CLI when present for full fidelity -- and verifies
    ``findings.json`` exists before returning, so the capability never advertises a
    ``findings_ref`` that does not exist (round-1 HIGH #3).

    Returns a SECRET-SAFE summary only (stage return codes / which path ran -- never
    stdout/stderr, which can carry enumerated secrets); the caller keeps it private.
    Any failure -- missing interpreter, launch error, timeout, a non-OK enum/report
    exit, or an absent ``findings.json`` -- raises ``ProviderError`` so the capability
    folds to a coded *error* result rather than a false ``complete`` (round-1 HIGH #1).
    """
    exe = shutil.which("aranum")
    if exe:
        enum_cmd = [exe] + list(argv[1:])
    else:
        auto = _vendor.resource("aranumtoolkit", "network", "auto-enum.sh")
        if not auto:
            raise ProviderError("aranum_orchestrator_unavailable")
        enum_cmd = ["bash", str(auto)] + list(argv[2:])

    runner = SubprocessRunner(default_timeout=900)
    enum = runner.run(enum_cmd, timeout=900)
    _raise_on_stage_failure(enum, "enum", _ARANUM_ENUM_OK_CODES,
                            unrunnable="aranum_orchestrator_unrunnable")

    # The enum stage produces only the raw tree; run the report stage to synthesize
    # the advertised findings.json in the SAME -o dir the public findings_ref names.
    out_dir = _argv_output_dir(argv)
    if not out_dir:
        raise ProviderError("aranum_output_dir_unknown")
    if exe:
        report_cmd = [exe, "report", str(out_dir)]
    else:
        rep = _vendor.resource("aranumtoolkit", "network", "report.py")
        if not rep:
            raise ProviderError("aranum_reporter_unavailable")
        report_cmd = [sys.executable, str(rep), str(out_dir)]
    report = runner.run(report_cmd, timeout=900)
    _raise_on_stage_failure(report, "report", _ARANUM_REPORT_OK_CODES,
                            unrunnable="aranum_reporter_unrunnable")

    if not (Path(out_dir) / "findings.json").is_file():
        # Both stages reported success but the advertised artifact is absent -> do not
        # claim complete with a dangling findings_ref.
        raise ProviderError("aranum_findings_missing")

    # "complete" is claimed ONLY when BOTH stages exit 0 (every dispatcher ran and a
    # full report was produced). A tolerated-but-nonzero code -- enum 4 (>=1 dispatcher
    # failed; for a single-service --only run that is the one requested service) or a
    # nonzero-but-accepted report code -- is a PARTIAL run: it ran and findings are
    # preserved by reference, but we must not over-claim completion (round-2 HIGH A).
    enum_rc = getattr(enum, "returncode", None)
    report_rc = getattr(report, "returncode", None)
    return {
        "enum_returncode": enum_rc,
        "report_returncode": report_rc,
        "incomplete": (enum_rc != 0) or (report_rc != 0),
        "via": "installed-cli" if exe else "vendored-orchestrator",
    }


# ====================================================================== closures
# Per-capability dependency-closure manifest (relative to the vendor root). The
# wheel-safety gate verifies every entry resolves+exists from an unrelated CWD.

# Static core the network-enum orchestrator needs, plus the non-obvious trees the
# dispatchers pull (standalones/creds, standalones/jabber).
_NETWORK_CORE: tuple[tuple[str, ...], ...] = (
    ("VERSION",),
    ("aranumtoolkit", "network", "auto-enum.sh"),
    ("aranumtoolkit", "network", "manifest.py"),
    ("aranumtoolkit", "network", "nmap-parse.py"),
    ("aranumtoolkit", "network", "plan.py"),
    ("aranumtoolkit", "network", "report.py"),
    ("aranumtoolkit", "network", "local-enum.py"),
    ("aranumtoolkit", "network", "_lib.sh"),
    ("aranumtoolkit", "network", "dispatchers.json"),
    ("aranumtoolkit", "network", "service-metadata.json"),
    ("aranumtoolkit", "network", "finding-kb.json"),
    ("standalones", "creds", "default-creds-sweep.py"),
    ("standalones", "creds", "default-creds.json"),
    ("standalones", "jabber", "jabber-admin-api-probe.sh"),
)

_DISPATCHERS_JSON = ("aranumtoolkit", "network", "dispatchers.json")


def _dispatcher_scripts() -> list[tuple[str, ...]]:
    """Resolve every dispatcher ``script`` named in dispatchers.json.

    Returns the relative resource tuples for each distinct enum-*.sh the
    network-enum orchestrator dispatches to. Never raises: an unreadable /
    malformed dispatchers.json yields ``[]`` (the gate then only checks core).
    """
    try:
        path = _vendor.resource(*_DISPATCHERS_JSON)
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, ModuleNotFoundError):
        return []
    scripts: list[tuple[str, ...]] = []
    seen: set[str] = set()
    for d in data.get("dispatchers", []):
        name = d.get("script")
        if isinstance(name, str) and name and name not in seen:
            seen.add(name)
            scripts.append(("aranumtoolkit", "network", name))
    return scripts


def network_enum_closure() -> list[tuple[str, ...]]:
    """Full dependency closure for the network-enum capability (core + dispatchers)."""
    return list(_NETWORK_CORE) + _dispatcher_scripts()


# ====================================================================== privesc subset
# LOCAL-PRIVESC round-1 #2: ship only an AUDITED READ-ONLY subset so
# ``mutating=False`` is honest. Invoke-PrivEscEnum.ps1 and Get-UnquotedServices.ps1
# WRITE probe files -> excluded. Each script below was audited free of filesystem
# write operations; the read-only gate test re-proves it.
_PRIVESC_SUBSET: dict[str, tuple[str, ...]] = {
    "linux": (
        "sudo-enum.sh",
        "suid-gtfobins.sh",
        "writable-files.sh",
        "cron-enum.sh",
        "capabilities-enum.sh",
        "host-posture.sh",
    ),
    "windows": (
        "Get-ADCSMisconfig.ps1",
        "Get-AlwaysInstallElevated.ps1",
        "Get-ScheduledTasks.ps1",
        "Get-ServiceMisconfig.ps1",
        "Get-TokenPrivileges.ps1",
        "Get-NamedPipes.ps1",
        "Get-PetitPotamSignals.ps1",
        "Get-PrintNightmare.ps1",
    ),
}


def privesc_subset_resources(os_name: str) -> list[tuple[str, ...]]:
    """Relative resource tuples for an OS's read-only privesc subset."""
    return [("standalones", os_name, s) for s in _PRIVESC_SUBSET.get(os_name, ())]


# MEDIUM (review 2): the read-only guarantee is pinned by the EXACT bytes of the
# audited subset scripts, not by a leaky write-op denylist (which misses `sed -i`,
# interpreter writes, `Set-Service`, `sc.exe config`, ...). SHA-256 of each shipped
# script at audit time; the regression test asserts the shipped bytes still match,
# so ANY content change (upstream re-sync or tamper) forces an explicit re-audit
# before the subset is trusted read-only again.
PRIVESC_SUBSET_SHA256: dict[tuple[str, str], str] = {
    ("linux", "sudo-enum.sh"): "19c3fccd66f95d88c6e6a93ba26b9a6be9a35fde00b291809827ae7387be28d6",
    ("linux", "suid-gtfobins.sh"): "8c381b8cf25809aa7322ce66866144b520b91f97457ea939734516be214183ab",
    ("linux", "writable-files.sh"): "825651536d6d1c6ddafd4c26a8873f43a0f1c8a638c5234fdc1776a79e290c70",
    ("linux", "cron-enum.sh"): "d9badab7b9a5b3aa7fa9c2a72118b6e6360f6d07908a4a370a81332f7d73717f",
    ("linux", "capabilities-enum.sh"): "91357aaa62653b8e6313c67e56902dee854f51bbf13dffb7ffe447732c11aab7",
    ("linux", "host-posture.sh"): "b7c264990d352bce91ce7c827a22123d6ebd152d0cf966f091a098b2d3eb2458",
    ("windows", "Get-ADCSMisconfig.ps1"): "40a677bd9a9adc9fd3741031512184734c1ead1e5e4becccf6ea9a20d3cd1150",
    ("windows", "Get-AlwaysInstallElevated.ps1"): "4fa145f95f0bb468f7bcbccc5cadd11aba71cd9cebb85733aaeb05f57e7f2bfa",
    ("windows", "Get-ScheduledTasks.ps1"): "2705b087c7908aa5fd8ddde6e53521063e2e04383aa69a56586a5917e6d6765b",
    ("windows", "Get-ServiceMisconfig.ps1"): "f592d2a6559e6eb7b9523a80a5e4bcd3850c30c42b8e0b729d9c2b46bd8bf253",
    ("windows", "Get-TokenPrivileges.ps1"): "52cb25743e53cc439cce7df38ff8b69501ee2ec28440343e47189a62385cea76",
    ("windows", "Get-NamedPipes.ps1"): "77db8a4dfe90787b2eeb30e499fcb87ec6e8cdc1f5392916e839d36cafa7419e",
    ("windows", "Get-PetitPotamSignals.ps1"): "289101ed501552f90391c35173d9aedf44320ecdb45ea54975a748853412a261",
    ("windows", "Get-PrintNightmare.ps1"): "1cab6d9ec820766fdf10d798282e6fbed89b289c335cb98b9d15639ad83f6399",
}

# Stable pentest meaning for every audited command.  These values are fixed
# provider metadata, never inferred from target-controlled output.  A private
# audit artifact pairs this technique with the exact shipped command bytes and
# the exact nonce-framed evidence returned for that command.
PRIVESC_CHECK_TECHNIQUES: dict[tuple[str, str], tuple[str, str]] = {
    ("linux", "sudo-enum.sh"): ("T1548.003", "Sudo and Sudo Caching"),
    ("linux", "suid-gtfobins.sh"): ("T1548.001", "Setuid and Setgid"),
    ("linux", "writable-files.sh"): ("T1222.002", "Linux and Mac File Permissions"),
    ("linux", "cron-enum.sh"): ("T1053.003", "Cron"),
    ("linux", "capabilities-enum.sh"): ("T1068", "Exploitation for Privilege Escalation"),
    ("linux", "host-posture.sh"): ("T1082", "System Information Discovery"),
    ("windows", "Get-ADCSMisconfig.ps1"): ("T1649", "Steal or Forge Authentication Certificates"),
    ("windows", "Get-AlwaysInstallElevated.ps1"): ("T1548.002", "Bypass User Account Control"),
    ("windows", "Get-ScheduledTasks.ps1"): ("T1053.005", "Scheduled Task/Job: Scheduled Task"),
    ("windows", "Get-ServiceMisconfig.ps1"): ("T1574.011", "Services Registry Permissions Weakness"),
    ("windows", "Get-TokenPrivileges.ps1"): ("T1134", "Access Token Manipulation"),
    ("windows", "Get-NamedPipes.ps1"): ("T1559", "Inter-Process Communication"),
    ("windows", "Get-PetitPotamSignals.ps1"): ("T1187", "Forced Authentication"),
    ("windows", "Get-PrintNightmare.ps1"): ("T1068", "Exploitation for Privilege Escalation"),
}


# ====================================================================== bounds
_DEFAULT_PER_SCRIPT_DEADLINE = 45      # seconds, remote `timeout` per script
_DEFAULT_OVERALL_DEADLINE = 300        # seconds, whole remote wrapper
_MAX_BYTES_CEIL = 1_048_576
_DEFAULT_MAX_BYTES = _MAX_BYTES_CEIL   # exhaustive default; still bounded per script
_SMBEXEC_FRAME_ATTEMPTS = 3


# ====================================================================== marker parser
# The read-only standalones emit section headers (``=== x ===`` / ``== x ==``) and
# signal lines ([!!] critical, [!] warn, [+]/MARKER:/WRITABLE: info).
#
# BLOCKER (review 2): the nonce authenticates nothing about the FRAME PRODUCER --
# a hostile/compromised remote host (or odd script output) can emit a valid
# nonce-framed section like ``=== <NT hash> ===``. So a section header is
# PROVIDER-CONTROLLED free text and must NEVER reach the public artifact, and the
# vector id must NEVER derive from it. Fix (same lesson as "allowlist values, not
# just keys"): map an exact AUDITED (script, header) pair to a FIXED section code
# baked from audited constants; collapse any unknown header to ``unknown``; derive
# the opaque vector id from fixed codes + ordinals only. The only strings that can
# appear in a public ``section`` are the baked codes below or ``unknown``.
_RE_SECTION = re.compile(r"^\s*={2,}\s*(.+?)\s*={2,}\s*$")
_RE_CRIT = re.compile(r"^\s*\[!!\]")
_RE_WARN = re.compile(r"^\s*\[!\]")
_RE_INFO = re.compile(r"^\s*(\[\+\]|MARKER:|WRITABLE:)")
_SLUG_RE = re.compile(r"[^a-z0-9]+")

SECTION_UNKNOWN = "unknown"
SECTION_PREAMBLE = "preamble"

# Audited, FIXED set of section headers each read-only subset script emits. The
# codes are slugs of THESE audited constants (computed at import from source
# literals, never from runtime provider text). Scripts with no ``=== header ===``
# sections (e.g. suid-gtfobins.sh, host-posture.sh) are absent -> their hits carry
# ``preamble``/``unknown``. A re-sync that changes headers updates this table
# (the SHA-256 subset pins force the re-audit).
_KNOWN_SECTION_HEADERS: dict[str, tuple[str, ...]] = {
    "sudo-enum.sh": (
        "sudo version", "sudo -l (no password)", "flags",
        "gtfobins matches in allowed commands",
        "wildcards / scripts in sudo allowed list (review for arg injection)"),
    "writable-files.sh": (
        "/etc sensitive", "/etc/systemd unit + drop-in files", "init scripts",
        "writable dirs in path",
        "world-writable files in /etc, /opt, /usr/local, /srv (top 50)",
        "world-writable dirs (top 30)",
        "files owned by current user in odd locations"),
    "cron-enum.sh": (
        "/etc/crontab", "/etc/cron.d/*", "/etc/cron.{hourly,daily,weekly,monthly}",
        "/var/spool/cron/* (per-user)", "anacron",
        "writable scripts referenced by cron",
        "writable files in cron.{daily,hourly,weekly,monthly} (root-run)",
        "at jobs + cron/at access control",
        "cron command wildcard-injection candidates",
        "systemd timers (modern cron)"),
    "capabilities-enum.sh": (
        "file capabilities (filesystem-wide)", "current process capabilities"),
    "Get-ServiceMisconfig.ps1": (
        "modifiable service binaries", "modifiable service registry keys",
        "service dacl (sc.exe sdshow) - non-builtin"),
}


def _norm_header(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _slug(text: str) -> str:
    """Slug a FIXED audited header into a stable code (alnum+dash, capped)."""
    s = _SLUG_RE.sub("-", (text or "").lower()).strip("-")
    return s[:48] or SECTION_UNKNOWN


# (script, normalized audited header) -> baked code. VALUES are baked constants.
_SECTION_CODE: dict[tuple[str, str], str] = {
    (script, _norm_header(h)): _slug(h)
    for script, headers in _KNOWN_SECTION_HEADERS.items()
    for h in headers
}


def _section_code(script: str, raw_header: str) -> str:
    """Map a provider-emitted header to a baked code, or ``unknown``. The return
    is ALWAYS one of the baked codes or ``unknown`` -- never provider text."""
    return _SECTION_CODE.get((script, _norm_header(raw_header)), SECTION_UNKNOWN)


def _severity(line: str) -> Optional[str]:
    if _RE_CRIT.match(line):
        return "critical"
    if _RE_WARN.match(line):
        return "warn"
    if _RE_INFO.match(line):
        return "info"
    return None


def parse_markers(script: str, decoded_output: str) -> list[dict[str, str]]:
    """Parse one script's decoded output into coded vectors (public-safe).

    Each vector: ``{vector_id, script, section, severity}``. ``script`` is from the
    audited allowlist, ``section`` is a BAKED code or ``unknown`` (never the raw
    header), ``severity`` is a fixed enum, and ``vector_id`` is an opaque,
    deterministic, NON-reversible id (sha256 of script|section_code|severity|
    ordinal) -- it encodes no evidence text and no raw header.
    """
    vectors: list[dict[str, str]] = []
    section = SECTION_PREAMBLE
    ordinal = 0
    for raw in (decoded_output or "").splitlines():
        m = _RE_SECTION.match(raw)
        if m:
            section = _section_code(script, m.group(1))   # baked code or 'unknown'
            continue
        sev = _severity(raw)
        if sev is None:
            continue
        digest = hashlib.sha256(
            f"{script}|{section}|{sev}|{ordinal}".encode("utf-8")).hexdigest()[:12]
        vectors.append({"vector_id": digest, "script": script,
                        "section": section, "severity": sev})
        ordinal += 1
    return vectors


# Remote framing. Only lines carrying the nonce are parsed; nxc banner/[+] auth
# lines (which may include the password) lack it and are discarded (#3).
_DONE = "__DONE__"


# Record frame: <nonce>|<name>|<rc>|<trunc>|<base64(output)>
# Terminator:   <nonce>|__DONE__|<count>|<truncated>


def parse_framed(stdout: str, nonce: str) -> tuple[dict[str, dict], Optional[dict]]:
    """Return ({script: {rc, output, truncated}}, done_or_None).

    Accepts ONLY ``<nonce>|<name>|<rc>|<trunc>|<base64(output)>`` records and the
    ``<nonce>|__DONE__|<count>|<truncated>`` terminator. A record whose base64 does
    not decode is dropped (never parsed as a finding). ``rc`` is the SCRIPT's
    return code (not ``head``'s); ``trunc`` is the remote truncation flag.
    """
    records: dict[str, dict] = {}
    done: Optional[dict] = None
    marker = nonce + "|"
    for line in (stdout or "").splitlines():
        if marker not in line:
            continue
        row = line.split(marker, 1)[1].rstrip("\n")
        parts = row.split("|")
        # terminator: __DONE__|count|truncated  (3 fields after the nonce marker)
        if len(parts) == 3 and parts[0] == _DONE:
            try:
                count = int(parts[1])
            except ValueError:
                continue
            if parts[2] in {"true", "false"}:
                done = {"count": count, "truncated": parts[2] == "true"}
            continue
        # record: name|rc|trunc|b64  (4 fields after the nonce marker)
        if len(parts) != 4 or parts[0] == _DONE:
            continue
        name, rc_s, trunc_s, b64 = parts
        try:
            output = base64.b64decode(b64, validate=True).decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            continue
        try:
            rc = int(rc_s)
        except ValueError:
            rc = None
        records[name] = {"rc": rc, "output": output,
                         "truncated": trunc_s == "true"}
    return records, done


# ====================================================================== wrappers
def _linux_wrapper(scripts: dict[str, str], nonce: str, *,
                   per_deadline: int, overall_deadline: int, max_bytes: int) -> str:
    """Build the Linux bash wrapper (runs under bash via the base64-shipped command).

    HIGH (review 2): each script is terminated at ``min(per_script, remaining
    overall)`` via ``timeout -k`` (kills the child, not merely the local nxc),
    the byte cap is enforced WHILE STREAMING via ``head -c`` (which SIGPIPEs the
    child at the cap), and the record carries the SCRIPT's return code
    (PIPESTATUS[1], not ``head``'s) plus a truncation flag. A field-5 frame keeps
    rc/trunc machine-parseable.
    """
    lines = [
        "set -u",
        # Non-interactive SSH commonly omits sbin even though read-only audit
        # utilities such as getcap live there. Preserve the remote PATH and add
        # only standard administrative directories.
        "export PATH=\"$PATH:/usr/local/sbin:/usr/sbin:/sbin\"",
        f"N={nonce}",
        f"OD={overall_deadline}",
        f"PD={per_deadline}",
        f"MB={max_bytes}",
        "C=0",
        "TR=false",
        "ST=$(date +%s)",
        "US=$(printf '\\037')",   # real 0x1f byte: rc delimiter inside the capture
        # frame: N|name|rc|trunc|b64out
        "emit(){ printf '%s|%s|%s|%s|%s\\n' \"$N\" \"$1\" \"$2\" \"$3\" \"$4\"; }",
        "run1(){",
        "  nm=\"$1\"; b=\"$2\"; rem=$(( ST + OD - $(date +%s) ))",
        "  if [ \"$rem\" -le 0 ]; then emit \"$nm\" 124 true \"\"; C=$((C+1)); TR=true; return; fi",
        "  t=$PD; [ \"$rem\" -lt \"$t\" ] && t=$rem",
        # stream through head -c (bounded memory + SIGPIPE kill at the cap); capture
        # the SCRIPT rc via PIPESTATUS[1] = `timeout bash` (base64-d[0] via here-string
        # | timeout bash[1] | head[2]), appended after the real 0x1f byte so it
        # survives command substitution.
        "  o=$(base64 -d <<<\"$b\" 2>/dev/null | timeout -k 2 \"$t\" bash 2>&1 | head -c \"$MB\"; printf '%s%s' \"$US\" \"${PIPESTATUS[1]}\")",
        "  rc=${o##*\"$US\"}; o=${o%\"$US\"*}",
        "  tr=false",
        "  if [ \"${#o}\" -ge \"$MB\" ] || [ \"$rc\" = 124 ] || [ \"$rc\" = 137 ] || [ \"$rc\" = 141 ]; then tr=true; TR=true; fi",
        "  e=$(printf '%s' \"$o\" | base64 2>/dev/null | tr -d '\\n')",
        "  emit \"$nm\" \"$rc\" \"$tr\" \"$e\"; C=$((C+1))",
        "}",
    ]
    for name, b64 in scripts.items():
        lines.append(f"run1 {name} {b64}")
    lines.append("printf '%s|%s|%s|%s\\n' \"$N\" \"__DONE__\" \"$C\" \"$TR\"")
    return "\n".join(lines)


def _windows_wrapper(scripts: dict[str, str], nonce: str, *,
                     per_deadline: int, overall_deadline: int, max_bytes: int) -> str:
    """Build the PowerShell wrapper (one nonce-framed record per script).

    HIGH (review 2): each script runs in a Start-Job child runspace bounded by
    ``Wait-Job -Timeout min(per_script, remaining overall)``; on timeout the child
    is KILLED with ``Stop-Job`` (not left to the local nxc timeout) and the record
    carries rc=124 + trunc=true. Output over the byte cap is trimmed + flagged.
    """
    # SMBExec ultimately launches each supplied command through a temporary
    # Windows service, whose command line is finite. Compress every script before
    # embedding it so even the largest audited check remains well below that
    # boundary. WinRM uses the same compact wrapper for consistent behavior.
    packed = {
        name: base64.b64encode(gzip.compress(base64.b64decode(encoded), mtime=0)).decode()
        for name, encoded in scripts.items()
    }
    header = (
        f"$N='{nonce}'; $OD={overall_deadline}; $PD={per_deadline}; $MB={max_bytes};"
        " $C=0; $TR=$false; $ST=[DateTime]::UtcNow;"
        # PowerShell variable names are case-insensitive. A former `$n`
        # parameter shadowed `$N`, replacing the nonce with the script name on a
        # real host. Use distinct names and explicit script scope.
        " function Emit($recordName,$recordRc,$recordTrunc,$recordOutput){"
        "Write-Output ($script:N+'|'+$recordName+'|'+$recordRc+'|'+$recordTrunc+'|'+$recordOutput)};"
        " function Run1($name,$b64){"
        " $rem=$OD-[int]([DateTime]::UtcNow-$ST).TotalSeconds;"
        " if($rem -le 0){Emit $name 124 'true' ''; $script:C++; $script:TR=$true; return};"
        " $t=[Math]::Min($PD,$rem); $rc=0; $tr=$false; $raw='';"
        " try{"
        " $packed=[Convert]::FromBase64String($b64);"
        " $mem=[IO.MemoryStream]::new($packed);"
        " $gz=[IO.Compression.GzipStream]::new($mem,[IO.Compression.CompressionMode]::Decompress);"
        " $reader=[IO.StreamReader]::new($gz,[Text.Encoding]::UTF8);"
        " $src=$reader.ReadToEnd(); $reader.Dispose(); $gz.Dispose(); $mem.Dispose();"
        " $j=Start-Job -ScriptBlock { param($s) & powershell -NoProfile -NonInteractive -Command $s 2>&1 | Out-String } -ArgumentList $src;"
        " if($null -eq (Wait-Job $j -Timeout $t)){ Stop-Job $j; $rc=124; $tr=$true; $script:TR=$true }"
        " else { $raw=[string](Receive-Job $j) };"
        " Remove-Job $j -Force;"
        " if($raw.Length -gt $MB){ $raw=$raw.Substring(0,$MB); $tr=$true; $script:TR=$true };"
        " $o=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($raw));"
        " Emit $name $rc ($tr.ToString().ToLower()) $o }"
        " catch{ Emit $name 1 'true' '' }; $script:C++ };"
    )
    body = "".join(f" Run1 '{name}' '{b64}';" for name, b64 in packed.items())
    footer = " Write-Output ($script:N+'|__DONE__|'+$C+'|'+$TR.ToString().ToLower());"
    return header + body + footer


def _linux_command(wrapper: str) -> str:
    """Ship the bash wrapper base64-encoded so it runs under bash (PIPESTATUS) and
    no quoting/metachars leak into the remote shell."""
    b = base64.b64encode(wrapper.encode("utf-8")).decode("ascii")
    return f"echo {b} | base64 -d | bash"


def _impacket_tool(name: str) -> str:
    """Resolve both distro and pip names from the active Python environment.

    Return the canonical distro name if neither is currently visible so the
    runner produces a truthful ``missing_tool`` result.
    """
    for candidate in (f"impacket-{name}", f"{name}.py"):
        found = shutil.which(candidate)
        if found:
            return found
    sibling = Path(sys.executable).with_name(f"{name}.py")
    return str(sibling) if sibling.is_file() else f"impacket-{name}"


def _transport_invocation(transport: str, host: str, cred: dict,
                          command: str) -> tuple[list[str], Optional[str]]:
    """Build one real transport invocation and optional stdin payload.

    SSH/WinRM use NetExec.  SMBExec deliberately uses Impacket's SMBExec
    implementation, not NetExec's similarly named execution-method label.  Its
    semi-interactive PowerShell shell receives the bounded wrapper on stdin.

    NOTE (accepted LOCAL exposure): NetExec and Impacket take authentication on
    their own argv. The secret can therefore be visible to another local process
    reading /proc while the child runs, but never enters the public envelope or
    transported evidence artifact. Revisit when either tool offers a safe
    per-process file/descriptor secret input.
    """
    if transport == "smbexec":
        user = str(cred.get("username") or "")
        domain = str(cred.get("domain") or "")
        identity = f"{domain}/{user}" if domain else user
        nt_hash = cred.get("nt_hash") or cred.get("hash")
        if cred.get("password") is not None and not nt_hash:
            identity += f":{cred['password']}"
        target = f"{identity}@{host}"
        argv = [_impacket_tool("smbexec"), "-shell-type", "powershell"]
        if nt_hash:
            hashes = str(nt_hash) if ":" in str(nt_hash) else f":{nt_hash}"
            argv += ["-hashes", hashes]
        argv.append(target)
        return argv, command + "\nexit\n"

    proto = transport
    argv = ["nxc", proto, str(host)]
    domain = cred.get("domain")
    local_auth = cred.get("auth_scope") == "local"
    if local_auth and transport == "winrm":
        argv.append("--local-auth")
    elif domain and transport in {"winrm", "smbexec"}:
        argv += ["-d", str(domain)]
    user = cred.get("username")
    if user:
        argv += ["-u", str(user)]
    nt_hash = cred.get("nt_hash") or cred.get("hash")
    if nt_hash:
        argv += ["-H", str(nt_hash)]       # PRIVATE argv only (local exposure, see above)
    elif cred.get("password") is not None:
        argv += ["-p", str(cred["password"])]  # PRIVATE argv only (local exposure, see above)
    argv += ["-X" if transport == "winrm" else "-x", command]
    return argv, None


def _smbexec_staged_input(command: str, nonce: str, check_name: str) -> str:
    """Stage a large PowerShell wrapper through bounded SMBExec commands.

    ``smbexec.py -shell-type powershell`` UTF-16/base64-encodes every input line
    before placing it in a temporary-service command. A seemingly safe 3 KiB
    wrapper can therefore exceed Windows' service command-line limit. Write a
    compressed wrapper to a unique, non-secret temp file in small chunks, execute
    it with one short line, and remove it in ``finally``. Each staging line emits
    a fixed marker because SMBExec otherwise treats a command with no output as a
    missing output file.
    """
    packed = base64.b64encode(gzip.compress(command.encode("utf-8"), mtime=0)).decode()
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", check_name)
    filename = f"purplesploit-{nonce}-{safe_name}.b64"
    path_expr = f"Join-Path $env:TEMP '{filename}'"
    chunks = [packed[offset:offset + 1400] for offset in range(0, len(packed), 1400)]
    lines = []
    for index, chunk in enumerate(chunks):
        writer = "Set-Content" if index == 0 else "Add-Content"
        lines.append(
            f"$f={path_expr};{writer} -LiteralPath $f -Value '{chunk}' "
            "-NoNewline -Encoding ascii;Write-Output 'PSSTAGE'"
        )
    lines.append(
        f"$N='{nonce}';$f={path_expr};try{{"
        "$z=[Convert]::FromBase64String((Get-Content -Raw -LiteralPath $f));"
        "$m=[IO.MemoryStream]::new($z);"
        "$g=[IO.Compression.GzipStream]::new($m,[IO.Compression.CompressionMode]::Decompress);"
        "$r=[IO.StreamReader]::new($g,[Text.Encoding]::UTF8);$s=$r.ReadToEnd();"
        "$r.Dispose();$g.Dispose();$m.Dispose();& ([ScriptBlock]::Create($s))"
        "}finally{Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue}"
    )
    return "\n".join([*lines, "exit", ""])


# ====================================================================== network-enum
def _network_schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="nmap_input", kind="path", required=True,
                           description="nmap file aranum consumes (aranum run -i).",
                           rationale="aranum run enumerates from an nmap scan.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="domain", kind="str", required=False,
                           description="AD domain (--domain).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="dc_ip", kind="ip", required=False,
                           description="Domain controller IP (--dc-ip).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="Authenticated-enum username (-u).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="Authenticated-enum password (-p).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="output_dir", kind="path", required=False,
                           description="Enumeration output root (aranum -o).",
                           source=SOURCE_ARANUM),
    ]


class AranumNetworkEnumProvider(CapabilityProvider):
    """Secret-safe provider for the aranum network-enum orchestrator.

    Orchestration, not a leaf: ``submit`` returns a registry-owned findings path
    BY REFERENCE (S1 contract gap #1). Deep execution via ``runtime.aranum_runner``
    (injected) or, absent one, a vendored-orchestrator reachability report. The
    whole runner result + the argv (with any password) stay private.
    """

    # None on the orchestrator (runs all dispatchers); set by generated per-dispatcher
    # subclasses to scope the orchestrator to one service via auto-enum.sh --only.
    only_service: Optional[str] = None

    @property
    def id(self) -> str:
        return "aranum/network-enum"

    def describe(self) -> CapabilitySpec:
        orchestrator_present = _vendor.resource_exists(
            "aranumtoolkit", "network", "auto-enum.sh")
        return CapabilitySpec(
            id=self.id, name="aranum network enumeration", category="enumeration",
            surface_kind="aranum", execution_mode="background",
            description="aranum run -i <nmap> -> report -> findings.json (by reference)",
            cred_requirements=(),
            coarse_params=(),
            metadata={"read_only": True, "mutating": False, "destructive": False,
                      "produces": "findings.json", "result_shape": "findings_by_reference",
                      "orchestrator_vendored": orchestrator_present},
        )

    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        spec = self.describe()
        scope = target_or_finding if isinstance(target_or_finding, dict) else {}
        cred = credential_ref if isinstance(credential_ref, dict) else {}
        prebound = {
            "nmap_input": scope.get("nmap_input"),
            "output_dir": scope.get("output_dir"),
            "domain": cred.get("domain") or scope.get("domain"),
            "dc_ip": cred.get("dc_ip") or scope.get("dc_ip"),
            "username": cred.get("username"),
            "password": cred.get("password"),       # SECRET -> private only
        }
        prebound = {k: v for k, v in prebound.items() if v is not None}
        bound = []
        for p in _network_schema():
            pre = prebound.get(p.name)
            public_default = None if p.secret else (pre if pre is not None else p.default)
            bound.append(replace(p, default=public_default, resolved=pre is not None))
        # Default to driving the vendored orchestrator when no runner is injected, so
        # network-enum actually executes on the stock surfaces (was a ran:false stub).
        runner = runtime.aranum_runner or _default_aranum_runner

        def execute(provided: dict) -> JobResult:
            values = {p.name: (prebound.get(p.name) if prebound.get(p.name) is not None
                               else p.default) for p in bound}
            values.update(provided)
            return self._run(values, runner)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    def _run(self, values: dict, runner) -> JobResult:
        # Resource closure resolved through the SINGLE adapter; a missing vendored
        # orchestrator folds to inconclusive, never a crash (#6).
        if not _vendor.resource_exists("aranumtoolkit", "network", "auto-enum.sh"):
            return make_job_result(
                self.id, "aranum", "inconclusive",
                public={"capability_id": self.id, "status": "inconclusive", "ran": False,
                        "error_code": "aranum_orchestrator_unavailable"})

        out_root = Path(values.get("output_dir") or "./aranum-enum")
        token = secrets.token_hex(6)
        findings_path = out_root / "network-enum" / token / "findings.json"
        run_argv = ["aranum", "run", "-i", str(values.get("nmap_input")),
                    "-o", str(out_root / "network-enum" / token)]
        if values.get("domain"):
            run_argv += ["--domain", str(values["domain"])]
        if values.get("dc_ip"):
            run_argv += ["--dc-ip", str(values["dc_ip"])]
        if values.get("username"):
            run_argv += ["-u", str(values["username"])]
        if values.get("password") is not None:
            run_argv += ["-p", str(values["password"])]  # PRIVATE argv only
        # Generated per-dispatcher capabilities scope the orchestrator to one service
        # via auto-enum.sh's --only; the base orchestrator capability runs all.
        if getattr(self, "only_service", None):
            run_argv += ["--only", str(self.only_service)]

        private: dict = {"argv": run_argv}
        if runner is not None:
            try:
                with provider_guard("aranum_runner_error"):
                    private["runner_result"] = runner(run_argv)
                # A runner may signal a partial run (e.g. enum exit 4: some/all
                # dispatchers failed but output was produced). Honor it so we never
                # over-claim completion; injected runners that don't set the flag keep
                # the prior "complete" contract. Findings are still referenced.
                rr = private.get("runner_result")
                incomplete = isinstance(rr, dict) and bool(rr.get("incomplete"))
                status, ran = ("incomplete" if incomplete else "complete"), True
            except ProviderError as exc:
                private["diagnostic_id"] = exc.diagnostic_id
                return make_job_result(
                    self.id, "aranum", "error",
                    public={"capability_id": self.id, "status": "error", "ran": True,
                            "findings_ref": str(findings_path), "error_code": exc.code},
                    private=private)
        else:
            status, ran = "running", False

        public = {
            "capability_id": self.id,
            "status": status,
            "ran": ran,
            "findings_ref": str(findings_path),   # registry-owned path, content not read
            "result_shape": "findings_by_reference",
        }
        return make_job_result(self.id, "aranum", status, public=public, private=private)


# ============================================= manifest-driven per-dispatcher capabilities
_DISPATCHERS_MANIFEST = ("aranumtoolkit", "network", "dispatchers.json")
_SERVICE_METADATA = ("aranumtoolkit", "network", "service-metadata.json")


class GeneratedAranumDispatcherProvider(AranumNetworkEnumProvider):
    """One enum capability per aranum dispatcher, GENERATED from the vendored
    ``dispatchers.json`` + ``service-metadata.json`` manifest aranum publishes.

    This is the parity-automation lever (ADR 11DEC2026): a new aranum dispatcher
    appears as ``aranum/enum/<service>`` with no purplesploit code change. Execution
    reuses the orchestrator scoped to this one service (auto-enum.sh ``--only``), so
    the generated capability actually RUNS, read-only, like network-enum.
    """

    def __init__(self, name: str, record: dict, svc_meta: dict, defaults: dict):
        self._name = str(name)
        # Coerce with isinstance, NOT ``x or {}``: a non-dict truthy value (e.g. the
        # metadata ``services["smb"] = 7``) would pass ``or {}`` unchanged and then
        # TypeError later in describe() (``key in 7``), aborting the whole catalog
        # via describe_all's provider_guard (round-2 HIGH B).
        self._record = record if isinstance(record, dict) else {}
        self._svc = svc_meta if isinstance(svc_meta, dict) else {}
        self._defaults = defaults if isinstance(defaults, dict) else {}
        self.only_service = self._name

    @property
    def id(self) -> str:
        return f"aranum/enum/{self._name}"

    def _meta_value(self, key, fallback=None):
        if key in self._svc:
            return self._svc[key]
        if key in self._defaults:
            return self._defaults[key]
        return fallback

    def describe(self) -> CapabilitySpec:
        requires_auth = bool(self._record.get("uses_credentials",
                                              self._defaults.get("requires_auth", False)))
        requires_opt_in = bool(self._meta_value("requires_opt_in", False))
        risk = self._meta_value("risk", "info")
        manual = bool(self._meta_value("manual", False))
        # Guard the iterable fields: a present-but-null/non-list value (e.g.
        # ``"phases": null`` or ``"tool_family": 7``) must not raise and abort the
        # whole catalog (round-2 HIGH B).
        tf_raw = self._record.get("tool_family", ())
        tool_family = tuple(tf_raw) if isinstance(tf_raw, (list, tuple)) else ()
        phases_raw = self._svc.get("phases", ())
        phases = (tuple(p.get("id") for p in phases_raw if isinstance(p, dict))
                  if isinstance(phases_raw, (list, tuple)) else ())
        return CapabilitySpec(
            id=self.id,
            name=f"aranum enum: {self._name}",
            category="enumeration",
            surface_kind="aranum",
            execution_mode="background",
            description=f"Read-only aranum enumeration of {self._name} "
                        f"(scoped auto-enum --only {self._name}).",
            cred_requirements=(),
            coarse_params=(),
            metadata={
                "read_only": True, "mutating": False, "destructive": False,
                "service": self._name,
                "dispatcher": self._record.get("script"),
                "tool_family": tool_family,
                "risk": risk,
                "requires_auth": requires_auth,
                "requires_opt_in": requires_opt_in,
                "manual": manual,
                "phases": phases,
                "generated_from": "dispatchers.json+service-metadata.json",
                "result_shape": "findings_by_reference",
            },
        )


def _generated_dispatcher_providers() -> list[GeneratedAranumDispatcherProvider]:
    """Build one provider per dispatcher from the vendored manifest. Forgiving: an
    unreadable/malformed/absent manifest yields ``[]`` (never raises), so a bad
    manifest degrades to the orchestrated network-enum capability rather than
    breaking registry construction."""
    try:
        dj_path = _vendor.resource(*_DISPATCHERS_MANIFEST)
        dispatchers = json.loads(Path(dj_path).read_text(encoding="utf-8")).get("dispatchers", [])
    except Exception:
        return []
    # A present-but-null/non-list "dispatchers" (e.g. {"dispatchers": null}) must not
    # blow up iteration below -- degrade to the orchestrated capability (HIGH #2).
    if not isinstance(dispatchers, list):
        return []
    try:
        sm_path = _vendor.resource(*_SERVICE_METADATA)
        sm = json.loads(Path(sm_path).read_text(encoding="utf-8"))
        services = sm.get("services", {}) if isinstance(sm, dict) else {}
        defaults = sm.get("defaults", {}) if isinstance(sm, dict) else {}
    except Exception:
        services, defaults = {}, {}
    # A present-but-null "services"/"defaults" would AttributeError on .get below.
    if not isinstance(services, dict):
        services = {}
    if not isinstance(defaults, dict):
        defaults = {}
    out, seen = [], set()
    for rec in dispatchers:
        try:
            if not isinstance(rec, dict):
                continue
            raw = rec.get("name")
            if raw is None:
                continue
            # Coerce to str BEFORE dedup so name 7 (int) and "7" (str) collapse to one
            # id ("aranum/enum/7") instead of two that collide at register() time.
            name = str(raw).strip()
            if not name or name in seen:
                continue
            seen.add(name)
            out.append(GeneratedAranumDispatcherProvider(
                name, rec, services.get(name, {}), defaults))
        except Exception:
            continue    # one bad record never drops the rest
    return out


# ====================================================================== privesc-enum
def _privesc_schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="target_host", kind="target_host", required=True,
                           description="Single host to enumerate over SSH, WinRM, or SMBExec.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="privesc_os", kind="str", required=False,
                           default="auto", choices=("auto", "linux", "windows"),
                           description="Check family; auto follows the selected transport.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="transport", kind="str", required=False,
                           default="auto", choices=("auto", "ssh", "winrm", "smbexec"),
                           description="Remote command transport (auto: SSH for Linux, WinRM for Windows).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="SSH/WinRM/SMBExec username (-u).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="SSH/WinRM/SMBExec password (-p).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="nt_hash", kind="str", required=False, secret=True,
                           description="NT hash for WinRM (-H).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="domain", kind="str", required=False,
                           description="AD domain for WinRM (-d).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="output_dir", kind="path", required=False,
                           description="Findings output root (registry-owned).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="per_script_deadline", kind="int", required=False,
                           default=_DEFAULT_PER_SCRIPT_DEADLINE,
                           description="Remote per-script timeout (s).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="overall_deadline", kind="int", required=False,
                           default=_DEFAULT_OVERALL_DEADLINE,
                           description="Remote whole-run deadline (s).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="max_bytes", kind="int", required=False,
                           default=_DEFAULT_MAX_BYTES,
                           description="Remote head -c cap per script.", source=SOURCE_ARANUM),
    ]


class AranumPrivescEnumProvider(CapabilityProvider):
    """Single-host privesc enumeration over SSH/WinRM/SMBExec (secret-safe)."""

    @property
    def id(self) -> str:
        return "aranum/privesc-enum"

    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id, name="aranum privesc enumeration", category="local_privesc",
            surface_kind="aranum", execution_mode="background",
            description="read-only host audit over SSH, WinRM, or Impacket SMBExec -> coded vectors",
            cred_requirements=("username", "credential"),
            coarse_params=(),
            metadata={"read_only": False, "mutating": False,
                      # Remote execution requires the destructive broker gate.
                      "destructive": True,
                      "transport": "SSH/nxc WinRM/Impacket SMBExec (base64, nonce-framed, remote-bounded)",
                      "subset_linux": list(_PRIVESC_SUBSET["linux"]),
                      "subset_windows": list(_PRIVESC_SUBSET["windows"])},
        )

    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        spec = self.describe()
        tgt = target_or_finding if isinstance(target_or_finding, dict) else {}
        host = (tgt.get("host") or tgt.get("ip") or
                (target_or_finding if isinstance(target_or_finding, str) else None))
        cred = credential_ref if isinstance(credential_ref, dict) else {}
        prebound = {
            "target_host": host,
            "username": cred.get("username"),
            "password": cred.get("password"),     # SECRET -> private only
            "nt_hash": cred.get("nt_hash") or cred.get("hash"),  # SECRET -> private only
            "domain": cred.get("domain"),
            "output_dir": tgt.get("output_dir") or (
                str(runtime.output_dir) if runtime.output_dir else None),
        }
        prebound = {k: v for k, v in prebound.items() if v is not None}
        bound = []
        for p in _privesc_schema():
            pre = prebound.get(p.name)
            public_default = None if p.secret else (pre if pre is not None else p.default)
            bound.append(replace(p, default=public_default, resolved=pre is not None))

        runner = runtime.command_runner
        authorizer = runtime.authorizer

        def execute(provided: dict) -> JobResult:
            values = {p.name: (prebound.get(p.name) if prebound.get(p.name) is not None
                               else p.default) for p in bound}
            values.update(provided)
            # Scope is private credential routing state, not an operator-editable
            # capability parameter. Preserve it so WinRM can use --local-auth.
            values["auth_scope"] = cred.get("auth_scope")
            values["local_auth_host"] = cred.get("local_auth_host")
            return self._run(values, runner, authorizer)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    def _resolve_transport(self, values: dict) -> tuple[str, str]:
        os_name = str(values.get("privesc_os") or "auto").lower()
        transport = str(values.get("transport") or "auto").lower()
        if transport == "auto":
            resolved_os = "linux" if os_name == "auto" else os_name
            return ("ssh" if resolved_os == "linux" else "winrm"), resolved_os
        resolved_os = "linux" if transport == "ssh" else "windows"
        return transport, resolved_os

    def _inconclusive(self, host: str, os_name: str, code: str,
                      private: Optional[dict] = None) -> JobResult:
        return make_job_result(
            self.id, "aranum", "inconclusive",
            public={"capability_id": self.id, "status": "inconclusive",
                    "os": os_name, "target_host": host, "error_code": code},
            private=private)

    def _run(self, values: dict, runner, authorizer) -> JobResult:
        host = str(values.get("target_host") or "")
        transport, os_name = self._resolve_transport(values)
        if os_name not in _PRIVESC_SUBSET:
            return self._inconclusive(host, os_name, "unsupported_os")
        requested_os = str(values.get("privesc_os") or "auto").lower()
        if requested_os != "auto" and requested_os != os_name:
            return self._inconclusive(host, os_name, "transport_os_conflict")

        # #6 fail-closed: the read-only subset must resolve from the vendor tree.
        subset = privesc_subset_resources(os_name)
        missing = [s[-1] for s in subset if not _vendor.resource_exists(*s)]
        if not subset or missing:
            return self._inconclusive(host, os_name, "aranum_standalones_unavailable",
                                      private={"missing": missing})

        # Optional gate (fail-closed on denial). The broker owns the full gate
        # chain (S2a); the adapter honors an injected authorizer when present.
        if authorizer is not None:
            try:
                with provider_guard("authorizer_error"):
                    verdict = authorizer.authorize("local_privesc_enum",
                                                   {"target_host": host, "os": os_name})
            except ProviderError as exc:
                return self._inconclusive(host, os_name, exc.code,
                                          private={"diagnostic_id": exc.diagnostic_id})
            if verdict == "denied":
                return make_job_result(
                    self.id, "aranum", "incomplete",
                    public={"capability_id": self.id, "status": "incomplete",
                            "os": os_name, "target_host": host, "error_code": "gate_denied"})

        if runner is None:
            return self._inconclusive(host, os_name, "no_command_runner")
        if not host:
            return self._inconclusive(host, os_name, "no_target_host")

        cred = {k: values.get(k) for k in (
            "username", "password", "nt_hash", "domain", "auth_scope", "local_auth_host",
        )}
        if not cred.get("username") or not (cred.get("password") is not None
                                            or cred.get("nt_hash")):
            return self._inconclusive(host, os_name, "missing_credentials")
        try:
            per_deadline = max(1, min(int(values.get("per_script_deadline")
                                          or _DEFAULT_PER_SCRIPT_DEADLINE), 600))
            overall = max(1, min(int(values.get("overall_deadline")
                                     or _DEFAULT_OVERALL_DEADLINE), 3600))
            max_bytes = max(1024, min(int(values.get("max_bytes") or _DEFAULT_MAX_BYTES),
                                      _MAX_BYTES_CEIL))
        except (TypeError, ValueError):
            per_deadline, overall, max_bytes = (_DEFAULT_PER_SCRIPT_DEADLINE,
                                                _DEFAULT_OVERALL_DEADLINE, _DEFAULT_MAX_BYTES)

        # Base64-ship each read-only script's source (#2 subset, no raw interpolation).
        scripts_b64: dict[str, str] = {}
        scripts_source: dict[str, str] = {}
        for rel in subset:
            try:
                src = _vendor.resource(*rel).read_bytes()
            except OSError:
                return self._inconclusive(host, os_name, "aranum_standalones_unavailable")
            scripts_b64[rel[-1]] = base64.b64encode(src).decode("ascii")
            scripts_source[rel[-1]] = src.decode("utf-8", "replace")

        nonce = secrets.token_hex(12)
        if os_name == "windows":
            command = _windows_wrapper(scripts_b64, nonce, per_deadline=per_deadline,
                                       overall_deadline=overall, max_bytes=max_bytes)
        else:
            wrapper = _linux_wrapper(scripts_b64, nonce, per_deadline=per_deadline,
                                     overall_deadline=overall, max_bytes=max_bytes)
            command = _linux_command(wrapper)   # base64-shipped so it runs under bash
        argv, input_data = _transport_invocation(transport, host, cred, command)

        # Transport. Local timeout is only a backstop; remote bounds are primary (#5).
        # Impacket SMBExec creates a temporary service whose command line is subject
        # to Windows' finite command-line limit. The full eight-check bundle is too
        # large, so execute one bounded, nonce-framed check per service invocation
        # and append a provider-owned aggregate completion marker only after all
        # invocations return. Target output still cannot forge completeness because
        # only expected script names are accepted below.
        transport_commands = [command]
        try:
            with provider_guard("transport_error"):
                if transport != "smbexec":
                    run = runner.run(argv, timeout=overall + 30, input_data=input_data)
                else:
                    started = time.monotonic()
                    stdout_parts: list[str] = []
                    stderr_parts: list[str] = []
                    timed_out = False
                    missing_tool = None
                    completed = 0
                    transport_commands = []
                    for name, encoded in scripts_b64.items():
                        captured = False
                        for _attempt in range(_SMBEXEC_FRAME_ATTEMPTS):
                            remaining = overall + 30 - (time.monotonic() - started)
                            if remaining <= 0:
                                timed_out = True
                                break
                            one = _windows_wrapper(
                                {name: encoded}, nonce, per_deadline=per_deadline,
                                overall_deadline=min(overall, max(1, int(remaining))),
                                max_bytes=max_bytes,
                            )
                            transport_commands.append(one)
                            one_argv, one_input = _transport_invocation(
                                transport, host, cred, one,
                            )
                            one_input = _smbexec_staged_input(one, nonce, name)
                            argv = one_argv
                            part = runner.run(one_argv, timeout=max(1, int(remaining)),
                                              input_data=one_input)
                            part_stdout = getattr(part, "stdout", "") or ""
                            part_stderr = getattr(part, "stderr", "") or ""
                            stdout_parts.append(part_stdout + (
                                "" if not part_stdout or part_stdout.endswith("\n") else "\n"))
                            stderr_parts.append(part_stderr + (
                                "" if not part_stderr or part_stderr.endswith("\n") else "\n"))
                            missing_tool = getattr(part, "missing_tool", None)
                            timed_out = timed_out or bool(getattr(part, "timed_out", False))
                            if missing_tool or timed_out:
                                break
                            part_records, _ = parse_framed(part_stdout, nonce)
                            if name in part_records:
                                captured = True
                                completed += 1
                                break
                        if missing_tool or timed_out:
                            break
                        # Impacket SMBExec can transiently miss its output file
                        # (STATUS_OBJECT_NAME_NOT_FOUND) while still returning 0.
                        # The nonce frame, not process status, is the success
                        # boundary; bounded retries make exhaustive collection
                        # reliable without ever guessing a completed check.
                        if not captured:
                            continue
                    if completed == len(scripts_b64):
                        stdout_parts.append(
                            f"{nonce}|{_DONE}|{len(scripts_b64)}|false\n"
                        )
                    run = SimpleNamespace(
                        returncode=0 if completed == len(scripts_b64) else None,
                        stdout="".join(stdout_parts), stderr="".join(stderr_parts),
                        timed_out=timed_out, missing_tool=missing_tool,
                    )
        except ProviderError as exc:
            return self._inconclusive(host, os_name, exc.code,
                                      private={"diagnostic_id": exc.diagnostic_id})

        return self._project(host, os_name, transport, scripts_source, run, nonce,
                             transport_commands, argv[0],
                             Path(values.get("output_dir") or "./aranum-privesc"))

    def _project(self, host, os_name, transport, scripts_source, run, nonce,
                 transport_commands, transport_tool, out_root) -> JobResult:
        """Parse nonce-framed records -> coded vectors; emit the public envelope.

        Public = coded status + numeric counts + a registry-owned findings path.
        Raw decoded output + the nxc result stay PRIVATE.
        """
        if getattr(run, "missing_tool", None):
            missing = "smbexec" if transport == "smbexec" else "nxc"
            return self._inconclusive(host, os_name, f"missing_dependency:{missing}",
                                      private={"missing_tool": run.missing_tool})

        records, done = parse_framed(getattr(run, "stdout", "") or "", nonce)
        expected_scripts = list(scripts_source)

        # Only records for an EXPECTED (allowlisted) script are processed -- a
        # record with a provider-chosen name is ignored, so a hostile host can
        # neither inject a bogus vector nor inflate the completeness counts.
        vectors: list[dict[str, str]] = []
        raw_private: dict[str, str] = {}
        present = []
        for name in expected_scripts:
            rec = records.get(name)
            if rec is None:
                continue
            present.append(rec)
            raw_private[name] = rec["output"]      # PRIVATE raw evidence (#4)
            vectors.extend(parse_markers(name, rec["output"]))

        checks_run = len(present)
        checks_expected = len(expected_scripts)
        # HIGH (review 2): truncation + per-record RC are decided from the FRAME the
        # remote wrapper emits (the SCRIPT rc, not head's), not re-derived locally.
        truncated = (any(r.get("truncated") for r in present)
                     or bool(done and done.get("truncated")))
        bad_rc = any(r.get("rc") != 0 for r in present)
        timed_out = bool(getattr(run, "timed_out", False))
        # A run is COMPLETE only if: the completion marker is present, every
        # expected script returned a record, none was truncated, every record RC is
        # 0, and the local transport did not time out. A timed-out / truncated /
        # non-zero-RC script can never report `complete` (#3/#5) -- but vectors are
        # still surfaced (forgiving: never lose a hit).
        complete = (done is not None
                    and done.get("count") == checks_expected
                    and checks_run >= checks_expected
                    and not truncated
                    and not bad_rc
                    and not timed_out)
        status = "complete" if complete else "incomplete"
        partial = not complete

        sev_counts = {"info": 0, "warn": 0, "critical": 0}
        for v in vectors:
            sev_counts[v["severity"]] = sev_counts.get(v["severity"], 0) + 1

        # Registry-owned findings path: coded vectors only, written public-safe.
        token = secrets.token_hex(6)
        findings_dir = out_root / "privesc-enum" / token
        findings_path = findings_dir / "findings.json"
        evidence_path = findings_dir / "audit-evidence.json"
        check_manifest = []
        exact_checks = []
        for name in expected_scripts:
            rec = records.get(name)
            source = scripts_source[name]
            technique_id, technique_name = PRIVESC_CHECK_TECHNIQUES[(os_name, name)]
            evidence = rec.get("output", "") if rec else ""
            summary = {
                "check_id": hashlib.sha256(f"{os_name}|{name}".encode()).hexdigest()[:16],
                "script": name,
                "technique_id": technique_id,
                "technique": technique_name,
                "command_sha256": hashlib.sha256(source.encode()).hexdigest(),
                "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest(),
                "returncode": rec.get("rc") if rec else None,
                "truncated": bool(rec and rec.get("truncated")),
                "captured": rec is not None,
            }
            check_manifest.append(summary)
            exact_checks.append({**summary, "command": source, "evidence": evidence})
        evidence_doc = {
            "schema": "aranum.host-audit-evidence.v1",
            "capability_id": self.id,
            "target_host": host,
            "os": os_name,
            "transport": transport,
            "transport_tool": Path(str(transport_tool)).name,
            "transport_commands": transport_commands,
            "checks": exact_checks,
        }
        findings_doc = {
            "schema": "aranum.privesc.v1",
            "capability_id": self.id, "os": os_name, "transport": transport,
            "target_host": host,
            "status": status, "partial": partial, "truncated": truncated,
            "checks_run": checks_run, "checks_expected": checks_expected,
            "vectors_found": len(vectors),
            "severity_counts": sev_counts,
            "checks": check_manifest,
            "vectors": vectors,                    # coded only; NO raw lines / secrets
        }
        wrote = False
        evidence_wrote = False
        try:
            with provider_guard("findings_write_error"):
                findings_dir.mkdir(parents=True, exist_ok=True)
                # Create secret-bearing evidence at 0600 from the start: write_text
                # would briefly create it world/group-readable (0644 under umask 022)
                # before a later chmod, a TOCTOU window on a shared output location.
                _write_private_0600(evidence_path,
                                    json.dumps(evidence_doc, indent=2) + "\n")
                evidence_wrote = True
                _write_private_0600(findings_path,
                                    json.dumps(findings_doc, indent=2) + "\n")
                wrote = True
        except ProviderError:
            wrote = False   # keep the capability forgiving; never lose the public counts

        public = {
            "capability_id": self.id,
            "status": status,
            "os": os_name,
            "transport": transport,
            "target_host": host,                   # operator-supplied, non-secret
            "checks_run": checks_run,
            "checks_expected": checks_expected,
            "vectors_found": len(vectors),
            "severity_counts": sev_counts,
            "truncated": truncated,
            "partial": partial,
            "findings_ref": str(findings_path) if wrote else None,
            "evidence_ref": str(evidence_path) if evidence_wrote else None,
        }
        if not complete:
            public["error_code"] = (
                "no_completion_marker" if done is None
                else "timeout" if timed_out
                else "truncated" if truncated
                else "script_error" if bad_rc
                else "incomplete")
        private = {
            "argv_summary": (["impacket-smbexec", "-shell-type", "powershell",
                              f"<identity>@{host}"] if transport == "smbexec" else
                             ["nxc", transport, host,
                              ("-X" if os_name == "windows" else "-x"),
                              "<bounded-private-privesc-wrapper>"]),
            "nonce": nonce,
            "raw_records": raw_private,             # raw aranum evidence (may hold secrets)
            "stdout": getattr(run, "stdout", ""),   # full nxc stdout (may hold [+] auth)
            "stderr": getattr(run, "stderr", ""),
            "done": done,
            "findings_doc": findings_doc,
            "evidence_doc": evidence_doc,
            "evidence_ref": str(evidence_path) if evidence_wrote else None,
        }
        return make_job_result(self.id, "aranum", status, public=public, private=private)
