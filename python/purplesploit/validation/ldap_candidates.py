"""Read-only LDAP candidates for operator-reviewed account techniques."""
from __future__ import annotations

import re

from . import probes
from .adcs_inventory import _addresses


_ROW = re.compile(
    r"(?mi)^\s*(?:LDAP\s+\S+\s+\d+\s+\S+\s+)?\[\+\]\s+Response for object\s*:")
_ACCOUNT = re.compile(r"^[^\s\\/:@]+$")


def _rows(result):
    if probes._tool_errored(result) or result.returncode != 0:
        return []
    text = probes._text(result)
    starts = list(_ROW.finditer(text))
    return [text[start.start():next_start.start() if next_start else len(text)]
            for start, next_start in zip(starts, starts[1:] + [None])]


def account_candidates(ctx, hosts):
    """Find scoped AS-REP and service-account candidates without persisting LDAP output.

    An empty result is inconclusive to the caller's ordinary synthetic scan. Only
    complete object rows with a safe account name become bound proposals.
    """
    dc = (ctx.config.dc_ip or "").rstrip(".").casefold()
    scope = {(host or "").rstrip(".").casefold() for host in hosts}
    if not dc or dc not in scope or not ctx.config.has_credentials():
        return []
    queries = (
        ("ASREP", "(&(objectCategory=person)(objectClass=user)"
         "(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
         ["sAMAccountName", "userAccountControl"]),
        ("KERBEROAST", "(&(objectCategory=person)(objectClass=user)"
         "(servicePrincipalName=*))",
         ["sAMAccountName", "servicePrincipalName"]),
    )
    found = set()
    for technique, ldap_filter, attrs in queries:
        try:
            result = probes._ldap_query(ctx, ldap_filter, attrs)
        except Exception:
            continue
        for row in _rows(result):
            account = probes._extract_attr(row, "sAMAccountName")
            if not account or not _ACCOUNT.fullmatch(account) or account.endswith("$"):
                continue
            if technique == "ASREP":
                uac = probes._parse_int(probes._extract_attr(row, "userAccountControl"))
                if uac is None or not uac & probes.UAC_DONT_REQ_PREAUTH:
                    continue
            else:
                spn = probes._extract_attr(row, "servicePrincipalName")
                if not spn or account.casefold() == "krbtgt":
                    continue
            found.add((technique, account))
    return [{"technique": technique, "host": ctx.config.dc_ip,
             "params": {"principal": account}}
            for technique, account in sorted(found)]


def computer_candidates(ctx, hosts, *, resolve=None):
    """Bind readable LAPS computer objects to requested member hosts only."""
    if not ctx.config.has_credentials():
        return []
    resolve = resolve or _addresses
    scope = [host for host in hosts if host]
    if not scope:
        return []
    ldap_filter = ("(&(objectCategory=computer)"
                   "(|(ms-Mcs-AdmPwd=*)(msLAPS-Password=*)))")
    try:
        result = probes._ldap_query(ctx, ldap_filter,
                                    ["sAMAccountName", "dNSHostName",
                                     "ms-Mcs-AdmPwd", "msLAPS-Password"])
    except Exception:
        return []
    found = set()
    for row in _rows(result):
        account = probes._extract_attr(row, "sAMAccountName")
        dns = probes._extract_attr(row, "dNSHostName")
        password = (probes._extract_attr(row, "ms-Mcs-AdmPwd")
                    or probes._extract_attr(row, "msLAPS-Password"))
        if (not account or not account.endswith("$")
                or not _ACCOUNT.fullmatch(account)
                or not dns or not re.fullmatch(r"[A-Za-z0-9._-]+", dns)
                or not password or password.strip().casefold() in
                {"(not set)", "none", "-"}
                or re.match(r"(?i)^(attribute not found|not set|no laps|does not have)\b",
                            password.strip())):
            continue
        short = account[:-1]
        dns_key = dns.rstrip(".").casefold()
        dns_addresses = resolve(dns_key)
        for host in scope:
            host_key = host.rstrip(".").casefold()
            if (host_key == dns_key or host_key == short.casefold()
                    or (dns_addresses and dns_addresses & resolve(host_key))):
                found.add((host, short))
    return [{"technique": "LAPS", "host": host,
             "params": {"target_host": host, "computer_name": short}}
            for host, short in sorted(found)]


def constrained_delegation_candidates(ctx, hosts, *, resolve=None):
    """Bind the operator's observed CIFS delegation SPNs to scoped hosts.

    The executor proves SMB access, so an HTTP-only SPN is not a viable
    standalone candidate. A bare scoped IP is never substituted for the SPN.
    """
    cfg = ctx.config
    principal = cfg.username or ""
    dc = (cfg.dc_ip or "").rstrip(".").casefold()
    scope = [host for host in hosts if host]
    if (not cfg.has_credentials() or not _ACCOUNT.fullmatch(principal)
            or dc not in {host.rstrip(".").casefold() for host in scope}):
        return []
    resolve = resolve or _addresses
    safe = re.sub(r"([\\()*\x00])", lambda m: f"\\{ord(m[1]):02x}", principal)
    try:
        result = probes._ldap_query(
            ctx, f"(sAMAccountName={safe})",
            ["sAMAccountName", "msDS-AllowedToDelegateTo", "userAccountControl"])
    except Exception:
        return []
    out = set()
    for row in _rows(result):
        account = probes._extract_attr(row, "sAMAccountName")
        uac = probes._parse_int(probes._extract_attr(row, "userAccountControl"))
        if (not account or account.casefold() != principal.casefold()
                or uac is None or not uac & probes.UAC_TRUSTED_TO_AUTH_FOR_DELEGATION):
            continue
        for spn in probes._delegation_cifs_spns(row):
            host = spn.split("/", 1)[1].rstrip(".")
            addresses = resolve(host)
            if addresses and any(addresses & resolve(scoped) for scoped in scope):
                out.add((host, spn))
    return [{"technique": "CONSTRAINED-DELEG-PT", "host": host,
             "params": {"deleg_principal": principal, "target_spn": spn,
                        "target_host": host}}
            for host, spn in sorted(out)]


def rbcd_computer_candidates(ctx, hosts, *, resolve=None):
    """Bind scoped computer DNS names before the RBCD ACL probe runs."""
    cfg = ctx.config
    scope = [host for host in hosts if host]
    dc = (cfg.dc_ip or "").rstrip(".").casefold()
    if (not cfg.has_credentials() or
            dc not in {host.rstrip(".").casefold() for host in scope}):
        return []
    resolve = resolve or _addresses
    try:
        result = probes._ldap_query(
            ctx, "(objectCategory=computer)", ["sAMAccountName", "dNSHostName"])
    except Exception:
        return []
    found = set()
    for row in _rows(result):
        sam = probes._extract_attr(row, "sAMAccountName")
        dns = probes._extract_attr(row, "dNSHostName")
        if (not sam or not sam.endswith("$") or not _ACCOUNT.fullmatch(sam)
                or not dns or not re.fullmatch(r"[A-Za-z0-9._-]+", dns)
                or sam[:-1].casefold() != dns.split(".", 1)[0].casefold()):
            continue
        addresses = resolve(dns)
        if any((dns.casefold().rstrip(".") == scoped.casefold().rstrip(".")
                or addresses and addresses & resolve(scoped)) for scoped in scope):
            found.add(dns)
    return [{"technique": "RBCD", "host": dns,
             "params": {"delegate_to": dns, "target_spn": "cifs/" + dns}}
            for dns in sorted(found)]
