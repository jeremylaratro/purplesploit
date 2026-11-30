"""Read published CA information directly from the forest Configuration partition.

The directory search reports multivalued certificateTemplates from LDAP JSON,
without treating a rendered NetExec or Certipy summary as a complete list.
Only bounded public CA metadata leaves this module.
"""
from __future__ import annotations

import json
import re

from .adcs_pki_inventory import _configuration_dn


_MAX_TEXT = 2_000_000
_MAX_CAS = 64
_MAX_TEMPLATES = 512
_NUMBER = re.compile(r"^[0-9]{1,10}$")


def _public_string(value, limit=512):
    if (not isinstance(value, str) or not value or len(value) > limit
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        return None
    return value


def parse_ca_objects(text: str, base_dn: str) -> list[dict] | None:
    """Accept only bounded Enrollment Services CA objects under the queried base."""
    if not text or len(text) > _MAX_TEXT:
        return None
    try:
        rows = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(rows, list) or len(rows) > _MAX_CAS:
        return None
    output = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            return None
        dn = _public_string(row.get("distinguishedName"), 1024)
        name = _public_string(row.get("cn"))
        classes = row.get("objectClass")
        if (not dn or not name or not dn.casefold().endswith("," + base_dn.casefold())
                or dn.casefold() in seen or not isinstance(classes, list)
                or "pkienrollmentservice" not in {str(x).casefold() for x in classes}):
            return None
        seen.add(dn.casefold())
        host = row.get("dNSHostName")
        if host is not None:
            host = _public_string(host)
            if host is None:
                return None
        templates = row.get("certificateTemplates") or []
        if (not isinstance(templates, list) or len(templates) > _MAX_TEMPLATES
                or any(_public_string(item) is None for item in templates)
                or len({item.casefold() for item in templates}) != len(templates)):
            return None
        flags = row.get("flags")
        if flags is not None and (not isinstance(flags, str) or not _NUMBER.fullmatch(flags)):
            return None
        output.append({"dn": dn, "name": name, "dns_host_name": host,
                       "published_templates": sorted(templates, key=str.casefold),
                       "flags": int(flags) if flags is not None else None})
    return sorted(output, key=lambda item: item["dn"].casefold())


def run_ca_info(ctx) -> dict:
    """Read CA objects using the operator-selected password or NT hash."""
    cfg = ctx.config
    report = {"schema": "purplesploit.adcs-ca-info.v1",
              "status": "inconclusive", "domain": cfg.domain, "dc_host": cfg.dc_ip,
              "configuration_naming_context": None, "enrollment_services_dn": None,
              "certificate_authorities": [], "ca_count": 0,
              "published_template_refs": 0, "reason": None}
    if ctx.authorizer.authorize("adcs_ca_info", {"dc_host": cfg.dc_ip}) == "denied":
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
    base = "CN=Enrollment Services,CN=Public Key Services,CN=Services," + config_dn
    report["configuration_naming_context"] = config_dn
    report["enrollment_services_dn"] = base
    secret = cfg.nt_hash or cfg.password
    if not secret:
        report["reason"] = "password_or_hash_required"
        return report
    argv = ["bloodyAD", "-d", cfg.domain, "-u", cfg.username, "-p", secret,
            "-H", cfg.dc_ip, "-i", cfg.dc_ip, "--json", "get", "search",
            "--base", base, "--filter", "(objectClass=pKIEnrollmentService)",
            "--attr", "cn,dNSHostName,certificateTemplates,flags,objectClass"]
    result = ctx.runner.run(argv, timeout=cfg.tool_timeout_s)
    if result.returncode != 0 or result.error or result.timed_out:
        report["reason"] = "ca_query_failed"
        return report
    rows = parse_ca_objects(result.stdout or "", base)
    if rows is None:
        report["reason"] = "ca_response_invalid"
        return report
    report["certificate_authorities"] = rows
    report["ca_count"] = len(rows)
    report["published_template_refs"] = sum(len(row["published_templates"]) for row in rows)
    report["status"] = "complete"
    return report
