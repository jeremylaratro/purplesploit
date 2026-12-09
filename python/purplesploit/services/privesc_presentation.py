"""Public, cross-surface presentation for Aranum privilege-escalation results.

The transport intentionally publishes coded markers rather than raw command output,
which can contain credentials.  This module turns those allowlisted markers into a
verbose operator finding without widening the public/private boundary.  Web, CLI,
and TUI call the same function, so they expose byte-for-byte equivalent structured
finding data.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
from typing import Any


_PRIVESC_IDS = frozenset({"aranum/privesc-enum", "aranum/fleet-privesc"})
_CODE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:%-]{0,252}$")
_IDENTIFIER = re.compile(r"^[0-9a-f]{12}$")
_SEVERITIES = frozenset({"info", "warn", "critical"})


def _check(title, technique, procedure, remediation, reference):
    return {
        "title": title,
        "technique": technique,
        "procedure": procedure,
        "remediation": remediation,
        "reference": reference,
    }


_CHECKS = {
    "sudo-enum.sh": _check(
        "Sudo policy and GTFOBins exposure", "Sudo and Sudo Caching",
        "Review passwordless sudo rules, permitted command arguments, wildcards, "
        "and each permitted binary's documented shell/file-write escapes.",
        "Remove unnecessary NOPASSWD rules, use absolute commands and constrained "
        "arguments, and avoid wildcard-capable privileged wrappers.",
        "https://gtfobins.github.io/#+sudo",
    ),
    "suid-gtfobins.sh": _check(
        "SUID/SGID GTFOBins exposure", "Setuid and Setgid",
        "Inventory SUID/SGID executables and compare non-standard binaries with "
        "GTFOBins SUID techniques.",
        "Remove unnecessary setuid/setgid bits and replace privileged helper "
        "binaries with narrowly scoped service or sudo rules.",
        "https://gtfobins.github.io/#+suid",
    ),
    "writable-files.sh": _check(
        "Privileged writable path exposure", "Writable File or Directory Hijack",
        "Check privileged configuration, service, startup, PATH, and application "
        "locations for files or directories writable by the current identity.",
        "Restrict ownership and write ACLs on privileged paths and remove "
        "world/group-writable components from privileged execution chains.",
        "https://attack.mitre.org/techniques/T1574/",
    ),
    "cron-enum.sh": _check(
        "Privileged scheduled task exposure", "Scheduled Task/Job",
        "Review cron entries, systemd timers, referenced scripts, wildcard "
        "arguments, and every writable component executed by a privileged job.",
        "Make privileged job definitions and referenced files root-owned and "
        "non-writable, use absolute paths, and remove unsafe wildcards.",
        "https://attack.mitre.org/techniques/T1053/",
    ),
    "capabilities-enum.sh": _check(
        "Linux capability exposure", "Abuse Elevation Control Mechanism",
        "Inventory file and process capabilities and determine whether the granted "
        "capability permits code execution, arbitrary file access, or identity change.",
        "Remove unnecessary capabilities and grant the smallest capability set to "
        "a dedicated, constrained service identity.",
        "https://man7.org/linux/man-pages/man7/capabilities.7.html",
    ),
    "host-posture.sh": _check(
        "Linux host privilege posture", "Local Privilege Escalation Posture",
        "Review the current identity, groups, operating-system and kernel posture, "
        "and privileged access exposed to that identity.",
        "Apply least privilege to groups and local authorization, then patch the "
        "host and remove unnecessary privileged access.",
        "https://attack.mitre.org/tactics/TA0004/",
    ),
    "Get-ADCSMisconfig.ps1": _check(
        "AD CS misconfiguration exposure", "Certificate Services Privilege Escalation",
        "Enumerate enterprise CAs and enabled templates, then review enrollment, "
        "subject-name, authentication EKU, issuance, and CA officer permissions.",
        "Restrict enrollment and CA administration, require approval where "
        "appropriate, and disable vulnerable template combinations.",
        "https://learn.microsoft.com/windows-server/identity/ad-cs/",
    ),
    "Get-AlwaysInstallElevated.ps1": _check(
        "AlwaysInstallElevated policy exposure", "Elevated Windows Installer Policy",
        "Verify that AlwaysInstallElevated is not enabled in both the machine and "
        "current-user Windows Installer policy locations.",
        "Disable AlwaysInstallElevated for both computer and user policy and remove "
        "untrusted installer deployment rights.",
        "https://learn.microsoft.com/windows/win32/msi/alwaysinstallelevated",
    ),
    "Get-ScheduledTasks.ps1": _check(
        "Privileged scheduled task exposure", "Scheduled Task/Job",
        "Inspect elevated scheduled tasks, their actions, arguments, working "
        "directories, and ACLs on every referenced executable or script.",
        "Restrict task and action ACLs, use trusted absolute paths, and run tasks "
        "with the least privileged service identity.",
        "https://attack.mitre.org/techniques/T1053/005/",
    ),
    "Get-ServiceMisconfig.ps1": _check(
        "Windows service permission exposure", "Service Permission Weakness",
        "Review elevated services for writable binaries, writable registry keys, "
        "unquoted paths, and service-control permissions granted to non-admin users.",
        "Harden service, binary, directory, and registry ACLs; quote executable "
        "paths and use a least-privileged service account.",
        "https://attack.mitre.org/techniques/T1574/011/",
    ),
    "Get-TokenPrivileges.ps1": _check(
        "Windows token privilege exposure", "Access Token Manipulation",
        "List the current token privileges and assess enabled or enableable "
        "impersonation, debug, backup, restore, ownership, and driver privileges.",
        "Remove unnecessary user-right assignments and run the account with a "
        "token containing only privileges required for its role.",
        "https://attack.mitre.org/techniques/T1134/",
    ),
    "Get-NamedPipes.ps1": _check(
        "Named pipe exposure", "Named Pipe Privilege Boundary Review",
        "Enumerate named pipes and inspect server process identity and pipe ACLs for "
        "cross-privilege clients, impersonation, or writable privileged endpoints.",
        "Restrict pipe ACLs, authenticate clients, and prevent privileged servers "
        "from impersonating untrusted connections.",
        "https://learn.microsoft.com/windows/win32/ipc/named-pipes",
    ),
    "Get-PetitPotamSignals.ps1": _check(
        "PetitPotam forced-authentication signal", "Forced Authentication",
        "Review EFSRPC exposure and relay protections, then perform only an "
        "authorized, isolated coercion/relay validation if confirmation is required.",
        "Apply current Microsoft mitigations, restrict NTLM and EFSRPC exposure, "
        "and enforce signing/channel binding on relay targets.",
        "https://msrc.microsoft.com/update-guide/vulnerability/ADV210003",
    ),
    "Get-PrintNightmare.ps1": _check(
        "PrintNightmare exposure", "Print Spooler Privilege Escalation",
        "Check Print Spooler state, point-and-print policy, driver installation "
        "restrictions, and installed security updates on the affected host.",
        "Disable the spooler where unnecessary, restrict driver installation and "
        "point-and-print, and apply current Windows security updates.",
        "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527",
    ),
}


def _load_coded_document(reference: Any, capability_id: str) -> dict:
    if not isinstance(reference, str) or not reference:
        return {}
    try:
        value = json.loads(Path(reference).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(value, dict) or value.get("capability_id") != capability_id:
        return {}
    return value


def _verification_command(script: str, os_name: str) -> str:
    if os_name == "windows" or script.lower().endswith(".ps1"):
        return (
            "powershell.exe -NoProfile -ExecutionPolicy Bypass "
            f"-File .\\{script}"
        )
    return f"bash ./{script}"


def _finding(item: dict, *, capability_id: str, target_host: str = "") -> dict | None:
    script = str(item.get("script") or "")
    # Findings artifacts are public-safe only because these values originate in
    # audited constants. Fail closed rather than echoing unexpected artifact text.
    if script not in _CHECKS:
        return None
    section = str(item.get("section") or "unknown")
    if not _CODE.fullmatch(section):
        section = "unknown"
    severity = str(item.get("severity") or "info")
    if severity not in _SEVERITIES:
        severity = "info"
    os_name = str(item.get("os") or ("windows" if script.endswith(".ps1") else "linux"))
    check = _CHECKS[script]
    section_label = section.replace("-", " ").strip().title()
    title = check["title"]
    if section not in {"", "unknown", "preamble"}:
        title = f"{title} — {section_label}"
    hosts = item.get("affected_hosts", [])
    affected_hosts = [
        str(host) for host in hosts
        if isinstance(host, str) and _HOST.fullmatch(host)
    ] if isinstance(hosts, list) else []
    if target_host and not affected_hosts and _HOST.fullmatch(target_host):
        affected_hosts = [target_host]
    try:
        occurrences = max(1, min(int(item.get("occurrences") or 1), 1_000_000))
    except (TypeError, ValueError):
        occurrences = 1
    summary = (
        f"The audited {script} check emitted a {severity} marker in section "
        f"{section}; {occurrences} occurrence{'s' if occurrences != 1 else ''} "
        f"across {len(affected_hosts)} host{'s' if len(affected_hosts) != 1 else ''}."
    )
    identifier = str(item.get("class_id") or item.get("vector_id") or "")
    if not _IDENTIFIER.fullmatch(identifier):
        identifier = "unknown"
    return {
        "id": identifier,
        "check_title": title,
        "category": "local_privilege_escalation",
        "technique": check["technique"],
        "verification": {
            "command": _verification_command(script, os_name),
            "procedure": check["procedure"],
            "expected_signal": (
                f"Review the {section} section and confirm the reported "
                f"{severity} condition remains present."
            ),
        },
        "observed_evidence": {
            "summary": summary,
            "source_script": script,
            "section": section,
            "marker_severity": severity,
            "affected_hosts": affected_hosts,
            "occurrences": occurrences,
            "secret_safe_projection": True,
        },
        "severity": severity,
        "confidence": "observed",
        "remediation": check["remediation"],
        "references": [check["reference"]],
        "source": {"capability_id": capability_id, "os": os_name},
    }


def present_coded_finding(attributes: dict, target_host: str = "",
                          capability_id: str = "") -> dict | None:
    """Present one canonical finding observation with the shared operator guidance.

    Execution sinks call this after transport evidence has already been reduced to
    the audited coded schema.  It deliberately uses the same allowlisted mapping as
    web/CLI/TUI result presentation, so durable dashboard findings retain the exact
    command, procedure, expected signal, remediation, and reference.
    """
    if not isinstance(attributes, dict):
        return None
    return _finding(
        attributes,
        capability_id=str(capability_id or "aranum/privesc-enum"),
        target_host=str(target_host or ""),
    )


def _group_single_host_vectors(records: list[dict], target_host: str) -> list[dict]:
    """Collapse repeated coded marker lines into one actionable check finding."""
    grouped: dict[tuple[str, str, str, str], dict] = {}
    for item in records:
        script = str(item.get("script") or "")
        if script not in _CHECKS:
            continue
        section = str(item.get("section") or "unknown")
        section = section if _CODE.fullmatch(section) else "unknown"
        severity = str(item.get("severity") or "info")
        severity = severity if severity in _SEVERITIES else "info"
        os_name = str(item.get("os") or ("windows" if script.endswith(".ps1") else "linux"))
        key = (os_name, script, section, severity)
        entry = grouped.setdefault(key, {
            "class_id": hashlib.sha256("|".join(key).encode()).hexdigest()[:12],
            "os": os_name,
            "script": script,
            "section": section,
            "severity": severity,
            "affected_hosts": [target_host] if _HOST.fullmatch(target_host) else [],
            "occurrences": 0,
        })
        entry["occurrences"] += 1
    return list(grouped.values())


def present_registry_result(envelope: dict) -> dict:
    """Return a public result enriched with canonical privesc finding records."""
    output = deepcopy(envelope)
    capability_id = output.get("capability_id")
    payload = output.get("result")
    if capability_id not in _PRIVESC_IDS or not isinstance(payload, dict):
        return output
    document = _load_coded_document(payload.get("findings_ref"), capability_id)
    if capability_id == "aranum/privesc-enum":
        records = document.get("vectors") if isinstance(document.get("vectors"), list) else []
        target_host = str(document.get("target_host") or payload.get("target_host") or "")
        records = _group_single_host_vectors(
            [item for item in records if isinstance(item, dict)], target_host,
        )
    else:
        records = document.get("classes") if isinstance(document.get("classes"), list) else []
        if not records and isinstance(payload.get("signal"), list):
            records = payload["signal"]
        target_host = ""
    if not records and not payload.get("findings_ref") and not payload.get("signal"):
        return output
    payload["findings_schema"] = "purplesploit.privesc.findings.v1"
    findings = (
        _finding(item, capability_id=capability_id, target_host=target_host)
        for item in records if isinstance(item, dict)
    )
    payload["findings"] = [item for item in findings if item is not None]
    payload["findings_count"] = len(payload["findings"])
    return output


__all__ = ["present_coded_finding", "present_registry_result"]
