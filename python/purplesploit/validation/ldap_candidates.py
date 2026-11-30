"""Read-only LDAP candidates for operator-reviewed account techniques."""
from __future__ import annotations

import re

from . import probes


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
