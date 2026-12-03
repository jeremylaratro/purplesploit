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
  ``nxc winrm``. The audited read-only standalone subset is base64-shipped,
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
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

from ..schema import CanonicalParamSpec, SOURCE_ARANUM
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, make_job_result, provider_guard,
                    ProviderError, record_diagnostic)
from ...vendor import aranum as _vendor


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


# ====================================================================== bounds
_DEFAULT_PER_SCRIPT_DEADLINE = 45      # seconds, remote `timeout` per script
_DEFAULT_OVERALL_DEADLINE = 300        # seconds, whole remote wrapper
_DEFAULT_MAX_BYTES = 65536             # remote `head -c` per script
_MAX_BYTES_CEIL = 1_048_576


# ====================================================================== marker parser
# The read-only standalones emit section headers (``=== x ===`` / ``== x ==``) and
# signal lines ([!!] critical, [!] warn, [+]/MARKER:/WRITABLE: info). We parse the
# DECODED aranum output into coded vectors. PUBLIC content is script name (from the
# allowlist), a sanitized section slug, severity, and an opaque vector id -- NEVER
# the raw line (#4). The raw lines are kept privately.
_RE_SECTION = re.compile(r"^\s*={2,}\s*(.+?)\s*={2,}\s*$")
_RE_CRIT = re.compile(r"^\s*\[!!\]")
_RE_WARN = re.compile(r"^\s*\[!\]")
_RE_INFO = re.compile(r"^\s*(\[\+\]|MARKER:|WRITABLE:)")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    """Conservative section slug: lowercase alnum+dash, capped. Defensive scrub so
    no free text / secret can ride in via a section header (#4)."""
    s = _SLUG_RE.sub("-", (text or "").lower()).strip("-")
    return s[:48] or "section"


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

    Each vector: ``{vector_id, script, section, severity}``. ``vector_id`` is an
    opaque, deterministic, NON-reversible id (sha256 of script|section|severity|
    ordinal) -- it encodes no evidence text. No raw line is included.
    """
    vectors: list[dict[str, str]] = []
    section = "preamble"
    ordinal = 0
    for raw in (decoded_output or "").splitlines():
        m = _RE_SECTION.match(raw)
        if m:
            section = _slug(m.group(1))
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


def parse_framed(stdout: str, nonce: str) -> tuple[dict[str, dict], Optional[dict]]:
    """Return ({script: {rc, output, truncated, max_bytes}}, done_or_None).

    Accepts ONLY ``<nonce>|<name>|<rc>|<base64(output)>`` records and the
    ``<nonce>|__DONE__|<count>|<truncated>`` terminator. A record whose base64
    does not decode is dropped (never parsed as a finding).
    """
    records: dict[str, dict] = {}
    done: Optional[dict] = None
    marker = nonce + "|"
    for line in (stdout or "").splitlines():
        if marker not in line:
            continue
        row = line.split(marker, 1)[1].strip()
        parts = row.split("|")
        # terminator: <nonce>|__DONE__|<count>|<truncated>  (3 fields after nonce)
        if len(parts) == 3 and parts[0] == _DONE:
            try:
                count = int(parts[1])
            except ValueError:
                continue
            if parts[2] in {"true", "false"}:
                done = {"count": count, "truncated": parts[2] == "true"}
            continue
        # record: <nonce>|<name>|<rc>|<base64(output)>  (3 fields after nonce)
        if len(parts) != 3 or parts[0] == _DONE:
            continue
        name, rc_s, b64 = parts
        try:
            output = base64.b64decode(b64, validate=True).decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            continue
        try:
            rc = int(rc_s)
        except ValueError:
            rc = None
        # ``truncated`` is decided against the byte cap by the caller (_project),
        # which knows max_bytes; default False here.
        records[name] = {"rc": rc, "output": output, "truncated": False}
    return records, done


# ====================================================================== wrappers
def _linux_wrapper(scripts: dict[str, str], nonce: str, *,
                   per_deadline: int, overall_deadline: int, max_bytes: int) -> str:
    """Build the base64-shipped Linux bash wrapper (one record per script).

    Each script runs under ``timeout`` + ``head -c`` (remote bounds, #5); output
    is base64'd into a nonce-framed record so no raw bytes are interpolated and
    nxc's own lines are never confused for findings.
    """
    lines = [
        "set -u",
        f"N={nonce}",
        f"OD={overall_deadline}",
        f"PD={per_deadline}",
        f"MB={max_bytes}",
        "C=0",
        "TR=false",
        "ST=$(date +%s)",
        "emit(){ printf '%s|%s|%s|%s\\n' \"$N\" \"$1\" \"$2\" \"$3\"; }",
        "run1(){",
        "  now=$(date +%s); [ $((now-ST)) -ge $OD ] && { TR=true; return; }",
        "  src=$(printf %s \"$2\" | base64 -d 2>/dev/null)",
        "  out=$(printf %s \"$src\" | timeout $PD bash 2>&1 | head -c $MB); rc=$?",
        "  b=$(printf %s \"$out\" | base64 2>/dev/null | tr -d '\\n')",
        "  emit \"$1\" \"$rc\" \"$b\"; C=$((C+1))",
        "  [ ${#out} -ge $MB ] && TR=true",
        "}",
    ]
    for name, b64 in scripts.items():
        lines.append(f"run1 {name} {b64}")
    lines.append("printf '%s|%s|%s|%s\\n' \"$N\" \"__DONE__\" \"$C\" \"$TR\"")
    return "\n".join(lines)


def _windows_wrapper(scripts: dict[str, str], nonce: str, *,
                     per_deadline: int, overall_deadline: int, max_bytes: int) -> str:
    """Build the PowerShell wrapper (one nonce-framed record per script)."""
    header = (
        f"$N='{nonce}'; $OD={overall_deadline}; $MB={max_bytes}; $C=0; $TR=$false;"
        " $ST=[DateTime]::UtcNow;"
        " function Emit($n,$r,$o){Write-Output ($N+'|'+$n+'|'+$r+'|'+$o)};"
        " function Run1($name,$b64){"
        " if((([DateTime]::UtcNow-$ST).TotalSeconds) -ge $OD){$script:TR=$true;return};"
        " try{"
        " $src=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64));"
        " $raw=(& powershell -NoProfile -NonInteractive -Command $src 2>&1 | Out-String);"
        " if($raw.Length -gt $MB){$raw=$raw.Substring(0,$MB);$script:TR=$true};"
        " $o=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($raw));"
        " Emit $name '0' $o }catch{ Emit $name '1' '' }; $script:C++ };"
    )
    body = "".join(f" Run1 '{name}' '{b64}';" for name, b64 in scripts.items())
    footer = " Write-Output ($N+'|__DONE__|'+$C+'|'+$TR.ToString().ToLower());"
    return header + body + footer


def _nxc_argv(os_name: str, host: str, cred: dict, command: str) -> list[str]:
    """Build the nxc transport argv. SSH uses ``-x``; WinRM uses ``-X``."""
    proto = "winrm" if os_name == "windows" else "ssh"
    exec_flag = "-X" if os_name == "windows" else "-x"
    argv = ["nxc", proto, str(host)]
    domain = cred.get("domain")
    if domain and os_name == "windows":
        argv += ["-d", str(domain)]
    user = cred.get("username")
    if user:
        argv += ["-u", str(user)]
    nt_hash = cred.get("nt_hash") or cred.get("hash")
    if nt_hash:
        argv += ["-H", str(nt_hash)]       # PRIVATE argv only
    elif cred.get("password") is not None:
        argv += ["-p", str(cred["password"])]  # PRIVATE argv only
    argv += [exec_flag, command]
    return argv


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
        runner = runtime.aranum_runner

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

        private: dict = {"argv": run_argv}
        if runner is not None:
            try:
                with provider_guard("aranum_runner_error"):
                    private["runner_result"] = runner(run_argv)
                status, ran = "complete", True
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


# ====================================================================== privesc-enum
def _privesc_schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="target_host", kind="target_host", required=True,
                           description="Single host to enumerate over ssh/winrm.",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="privesc_os", kind="str", required=False,
                           default="auto", choices=("auto", "linux", "windows"),
                           description="Transport/script OS (auto -> linux/ssh).",
                           source=SOURCE_ARANUM),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="SSH/WinRM username (-u).", source=SOURCE_ARANUM),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="SSH/WinRM password (-p).", source=SOURCE_ARANUM),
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
    """Single-host privesc enumeration over nxc ssh/winrm (read-only, secret-safe)."""

    @property
    def id(self) -> str:
        return "aranum/privesc-enum"

    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id, name="aranum privesc enumeration", category="local_privesc",
            surface_kind="aranum", execution_mode="background",
            description="read-only aranum privesc checks over nxc ssh/winrm -> coded vectors",
            cred_requirements=("username", "credential"),
            coarse_params=(),
            metadata={"read_only": True, "mutating": False,
                      # remote code execution (read-only intent) -> destructive gate
                      "destructive": True,
                      "transport": "nxc ssh/winrm (base64, nonce-framed, remote-bounded)",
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
            return self._run(values, runner, authorizer)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    def _resolve_os(self, values: dict) -> str:
        os_name = str(values.get("privesc_os") or "auto").lower()
        return "linux" if os_name == "auto" else os_name

    def _inconclusive(self, host: str, os_name: str, code: str,
                      private: Optional[dict] = None) -> JobResult:
        return make_job_result(
            self.id, "aranum", "inconclusive",
            public={"capability_id": self.id, "status": "inconclusive",
                    "os": os_name, "target_host": host, "error_code": code},
            private=private)

    def _run(self, values: dict, runner, authorizer) -> JobResult:
        host = str(values.get("target_host") or "")
        os_name = self._resolve_os(values)
        if os_name not in _PRIVESC_SUBSET:
            return self._inconclusive(host, os_name, "unsupported_os")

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

        cred = {k: values.get(k) for k in ("username", "password", "nt_hash", "domain")}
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
        for rel in subset:
            try:
                src = _vendor.resource(*rel).read_bytes()
            except OSError:
                return self._inconclusive(host, os_name, "aranum_standalones_unavailable")
            scripts_b64[rel[-1]] = base64.b64encode(src).decode("ascii")

        nonce = secrets.token_hex(12)
        if os_name == "windows":
            command = _windows_wrapper(scripts_b64, nonce, per_deadline=per_deadline,
                                       overall_deadline=overall, max_bytes=max_bytes)
        else:
            command = _linux_wrapper(scripts_b64, nonce, per_deadline=per_deadline,
                                     overall_deadline=overall, max_bytes=max_bytes)
        argv = _nxc_argv(os_name, host, cred, command)

        # Transport. Local timeout is only a backstop; remote bounds are primary (#5).
        try:
            with provider_guard("transport_error"):
                run = runner.run(argv, timeout=overall + 30)
        except ProviderError as exc:
            return self._inconclusive(host, os_name, exc.code,
                                      private={"diagnostic_id": exc.diagnostic_id})

        return self._project(host, os_name, list(scripts_b64), run, nonce, max_bytes,
                             Path(values.get("output_dir") or "./aranum-privesc"))

    def _project(self, host, os_name, expected_scripts, run, nonce, max_bytes,
                 out_root) -> JobResult:
        """Parse nonce-framed records -> coded vectors; emit the public envelope.

        Public = coded status + numeric counts + a registry-owned findings path.
        Raw decoded output + the nxc result stay PRIVATE.
        """
        if getattr(run, "missing_tool", None):
            return self._inconclusive(host, os_name, "missing_dependency:nxc",
                                      private={"missing_tool": run.missing_tool})

        records, done = parse_framed(getattr(run, "stdout", "") or "", nonce)
        # refine truncation using the byte cap
        for name, rec in records.items():
            rec["truncated"] = len(rec["output"].encode("utf-8", "replace")) >= max_bytes

        vectors: list[dict[str, str]] = []
        raw_private: dict[str, str] = {}
        for name in expected_scripts:
            rec = records.get(name)
            if rec is None:
                continue
            raw_private[name] = rec["output"]      # PRIVATE raw evidence (#4)
            vectors.extend(parse_markers(name, rec["output"]))

        checks_run = len(records)
        checks_expected = len(expected_scripts)
        truncated = any(r.get("truncated") for r in records.values())
        timed_out = bool(getattr(run, "timed_out", False))
        # #3/#5: a lone hit never makes an incomplete run pass.
        complete = (done is not None and checks_run >= checks_expected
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
        findings_doc = {
            "schema": "aranum.privesc.v1",
            "capability_id": self.id, "os": os_name, "target_host": host,
            "status": status, "partial": partial, "truncated": truncated,
            "checks_run": checks_run, "checks_expected": checks_expected,
            "vectors_found": len(vectors),
            "severity_counts": sev_counts,
            "vectors": vectors,                    # coded only; NO raw lines / secrets
        }
        wrote = False
        try:
            with provider_guard("findings_write_error"):
                findings_dir.mkdir(parents=True, exist_ok=True)
                findings_path.write_text(json.dumps(findings_doc, indent=2) + "\n",
                                         encoding="utf-8")
                wrote = True
        except ProviderError:
            wrote = False   # keep the capability forgiving; never lose the public counts

        public = {
            "capability_id": self.id,
            "status": status,
            "os": os_name,
            "target_host": host,                   # operator-supplied, non-secret
            "checks_run": checks_run,
            "checks_expected": checks_expected,
            "vectors_found": len(vectors),
            "severity_counts": sev_counts,
            "truncated": truncated,
            "partial": partial,
            "findings_ref": str(findings_path) if wrote else None,
        }
        if not complete:
            public["error_code"] = ("no_completion_marker" if done is None
                                    else "timeout" if timed_out else "incomplete")
        private = {
            "argv_summary": ["nxc", ("winrm" if os_name == "windows" else "ssh"),
                             host, "-x", "<bounded-private-privesc-wrapper>"],
            "nonce": nonce,
            "raw_records": raw_private,             # raw aranum evidence (may hold secrets)
            "stdout": getattr(run, "stdout", ""),   # full nxc stdout (may hold [+] auth)
            "stderr": getattr(run, "stderr", ""),
            "done": done,
            "findings_doc": findings_doc,
        }
        return make_job_result(self.id, "aranum", status, public=public, private=private)
