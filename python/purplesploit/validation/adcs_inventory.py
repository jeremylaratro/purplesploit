"""Read-only, operator-dispatchable ADCS CA and template inventory.

Only bounded public topology fields are emitted. The Certipy transcript and
the authentication material remain runtime-only; a failed read is inconclusive.
"""
from __future__ import annotations

import re
import ipaddress
import socket

from . import probes


_FIELD = re.compile(r"^\s*([^:]+?)\s*:\s*(.*?)\s*$")
_ESC = re.compile(r"^ESC\d{1,2}$", re.I)


def _clean(value):
    return "".join(char for char in str(value or "") if ord(char) >= 32 and ord(char) != 127)[:256].strip()


def parse_certipy_inventory(text):
    """Extract CA/template facts from a complete ``certipy-ad find -stdout`` read."""
    cas, templates = [], []
    section = None
    current = None
    seen_ca = seen_templates = False

    for line in (text or "").splitlines():
        heading = line.strip()
        if heading == "Certificate Authorities":
            section, current, seen_ca = "ca", None, True
            continue
        if heading == "Certificate Templates":
            section, current, seen_templates = "template", None, True
            continue
        match = _FIELD.match(line)
        if not match:
            continue
        key, value = match[1].strip(), _clean(match[2])
        normalized = key.casefold()
        if section == "ca" and normalized == "ca name" and value:
            current = {"name": value, "dns_name": None, "esc": []}
            cas.append(current)
        elif section == "template" and normalized == "template name" and value:
            current = {"name": value, "certificate_authorities": [], "esc": []}
            templates.append(current)
        elif current is not None and section == "ca" and normalized == "dns name":
            current["dns_name"] = value or None
        elif current is not None and section == "template" and normalized == "certificate authorities":
            current["certificate_authorities"] = [_clean(item) for item in value.split(",")
                                                  if _clean(item)]
        elif current is not None and _ESC.fullmatch(key) and value:
            marker = key.upper()
            if marker not in current["esc"]:
                current["esc"].append(marker)
    return {"complete": seen_ca and seen_templates,
            "certificate_authorities": cas, "certificate_templates": templates}


def run_inventory(ctx, *, vulnerable_only=False):
    """Run one bounded Certipy read and return a secret-free operator result."""
    cfg = ctx.config
    report = {
        "schema": "purplesploit.adcs-inventory.v1",
        "status": "inconclusive",
        "domain": cfg.domain,
        "dc_host": cfg.dc_ip,
        "vulnerable_only": bool(vulnerable_only),
        "certificate_authorities": [],
        "certificate_templates": [],
        "ca_count": 0,
        "template_count": 0,
        "vulnerable_template_count": 0,
        "reason": None,
    }
    if ctx.authorizer.authorize("adcs_inventory", {"dc_host": cfg.dc_ip}) == "denied":
        report["reason"] = "authorization_denied"
        return report
    if not cfg.username or not cfg.has_credentials():
        report["reason"] = "credential_required"
        return report
    try:
        result = probes._certipy_find(ctx, vulnerable=vulnerable_only)
    except Exception:
        report["reason"] = "tool_unavailable"
        return report
    if result.returncode != 0 or result.error or result.timed_out or probes._tool_errored(result):
        report["reason"] = "tool_failed"
        return report
    parsed = parse_certipy_inventory(probes._text(result))
    if not parsed.pop("complete"):
        report["reason"] = "incomplete_response"
        return report
    report.update(parsed)
    report["ca_count"] = len(parsed["certificate_authorities"])
    report["template_count"] = len(parsed["certificate_templates"])
    report["vulnerable_template_count"] = sum(
        bool(item["esc"]) for item in parsed["certificate_templates"])
    report["status"] = "complete"
    return report


def esc1_candidates(report, hosts, *, resolve=None):
    """Return every observed ESC1 template/issuer on an in-scope CA host."""
    if report.get("status") != "complete":
        return []
    resolve = resolve or _addresses
    scope = {_clean(host).rstrip('.').casefold() for host in hosts if host}
    resolved = {host: resolve(host) for host in scope}
    authorities = report.get("certificate_authorities") or []
    templates = report.get("certificate_templates") or []
    matches = set()
    for ca in authorities:
        name, dns = ca.get("name"), ca.get("dns_name")
        if not name or not dns:
            continue
        normalized = dns.rstrip('.').casefold()
        ca_addresses = resolve(normalized)
        in_scope = sorted(host for host in scope if host == normalized
                          or (ca_addresses and ca_addresses & resolved[host]))
        if not in_scope:
            continue
        if sum(item.get("name", "").casefold() == name.casefold()
               for item in authorities) != 1:
            continue
        for template in templates:
            if ("ESC1" in template.get("esc", [])
                    and any(issuer.casefold() == name.casefold()
                            for issuer in template.get("certificate_authorities", []))
                    and template.get("name")):
                matches.add((template["name"], name, normalized, in_scope[0]))
    return [{"host": selected_host,
             "params": {"template": template, "ca": ca, "ca_host": ca_host}}
            for template, ca, ca_host, selected_host in sorted(matches)]


def single_esc1_binding(report, hosts, *, resolve=None):
    """Compatibility helper for callers that require an unambiguous route."""
    matches = esc1_candidates(report, hosts, resolve=resolve)
    if len(matches) != 1:
        return None
    return matches[0]["params"]


def _addresses(host):
    try:
        return {str(ipaddress.ip_address(host))}
    except ValueError:
        pass
    try:
        return {item[4][0] for item in socket.getaddrinfo(host, None,
                                                         type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return set()
