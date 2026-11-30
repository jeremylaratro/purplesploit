"""Read-only inventory of ADCS objects in the forest Configuration partition.

RootDSE supplies the actual Configuration naming context, so a child-domain
operator does not have to guess the forest root. NetExec reads only public PKI
topology attributes from that subtree. Raw transcripts stay in memory.
"""
from __future__ import annotations

import re
import tempfile

from . import probes


_CONFIG_DN = re.compile(r"^CN=Configuration,DC=[A-Za-z0-9_-]+(?:,DC=[A-Za-z0-9_-]+)*$", re.I)
_OBJECT = re.compile(r"\[\+\]\s+Response for object:\s*(.+)$", re.I)
_ATTRIBUTE = re.compile(
    r"^LDAP\s+\S+\s+\d+\s+\S+\s+(cn|dNSHostName)\s+(.+)$",
    re.I,
)
_MAX_OBJECTS = 512
_MAX_TEXT = 2_000_000


def _configuration_dn(text: str) -> str | None:
    values = re.findall(r"(?im)^configurationNamingContext:\s*(.+?)\s*$", text or "")
    return values[0] if len(values) == 1 and _CONFIG_DN.fullmatch(values[0]) else None


def parse_pki_objects(text: str, base_dn: str) -> list[dict] | None:
    """Parse bounded NetExec LDAP rows; require the queried base to appear."""
    if not text or len(text) > _MAX_TEXT:
        return None
    rows: list[dict] = []
    seen: set[str] = set()
    current = None
    base = base_dn.casefold()
    for line in text.splitlines():
        match = _OBJECT.search(line)
        if match:
            dn = match[1].strip()
            folded = dn.casefold()
            if (not dn or len(dn) > 1024 or folded in seen
                    or (folded != base and not folded.endswith("," + base))):
                return None
            seen.add(folded)
            current = {"dn": dn, "name": None, "dns_host_name": None}
            rows.append(current)
            if len(rows) > _MAX_OBJECTS:
                return None
            continue
        if current is None:
            continue
        match = _ATTRIBUTE.match(line)
        if not match:
            continue
        name, value = match[1].casefold(), match[2].strip()
        if not value or len(value) > 512 or any(ord(c) < 32 for c in value):
            return None
        if name == "cn":
            current["name"] = value
        elif name == "dnshostname":
            current["dns_host_name"] = value
    return rows if base in seen else None


def run_pki_inventory(ctx) -> dict:
    """Read forest PKI topology using the operator's selected identity."""
    cfg = ctx.config
    report = {"schema": "purplesploit.adcs-pki-inventory.v1",
              "status": "inconclusive", "domain": cfg.domain, "dc_host": cfg.dc_ip,
              "configuration_naming_context": None, "pki_base_dn": None,
              "objects": [], "object_count": 0, "reason": None}
    if ctx.authorizer.authorize("adcs_pki_inventory", {"dc_host": cfg.dc_ip}) == "denied":
        report["reason"] = "authorization_denied"
        return report
    if not cfg.username or not cfg.has_credentials():
        report["reason"] = "credential_required"
        return report
    target = f"[{cfg.dc_ip}]" if ":" in cfg.dc_ip else cfg.dc_ip
    root_argv = ["ldapsearch", "-LLL", "-x", "-H", f"ldap://{target}",
                 "-b", "", "-s", "base", "(objectClass=*)",
                 "configurationNamingContext"]
    root = ctx.runner.run(root_argv, timeout=cfg.tool_timeout_s)
    if root.returncode != 0 or root.error or root.timed_out:
        report["reason"] = "rootdse_read_failed"
        return report
    config_dn = _configuration_dn(root.stdout or "")
    if not config_dn:
        report["reason"] = "configuration_naming_context_unavailable"
        return report
    base = "CN=Public Key Services,CN=Services," + config_dn
    report["configuration_naming_context"] = config_dn
    report["pki_base_dn"] = base
    argv = ["nxc", "ldap", cfg.dc_ip, *probes._nxc_auth(cfg),
            "--base-dn", base, "--query", "(objectClass=*)",
            "cn dNSHostName"]
    with tempfile.TemporaryDirectory(prefix="purplesploit-pki-") as scratch:
        result = ctx.runner.run(argv, env={"NXC_PATH": scratch},
                                timeout=cfg.tool_timeout_s)
    if (result.returncode != 0 or result.error or result.timed_out
            or probes._tool_errored(result)):
        report["reason"] = "pki_query_failed"
        return report
    rows = parse_pki_objects(result.stdout or "", base)
    if rows is None:
        report["reason"] = "pki_response_incomplete"
        return report
    report["objects"] = rows
    report["object_count"] = len(rows)
    report["status"] = "complete"
    return report
