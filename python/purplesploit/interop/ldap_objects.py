"""Shared LDAP-object → AD graph mapping for ldapdomaindump and bloodyAD --json.

Both tools emit LDAP objects (users/groups/computers) as attribute bags. This module
turns one object into a canonical graph node (via the IdentityIndex, so it joins
BloodHound + aranum facts by SID/FQDN), carries the escalation-relevant properties
(UAC-derived flags, SPN presence, adminCount), and wires MEMBER_OF from memberOf /
member / primaryGroupID. All values are redacted (design F9). ACL/security-descriptor
parsing is intentionally left to the BloodHound path (richer, already implemented);
these sources add object + membership + UAC corroboration.
"""
from __future__ import annotations

from typing import Any, Optional

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from .ad_identity import IdentityIndex, normalize_fqdn
from .ad_redaction import redact

# userAccountControl bit flags relevant to escalation analysis (S2 predicates).
UAC_FLAGS = {
    0x0002: "ACCOUNTDISABLE",
    0x0020: "PASSWD_NOTREQD",
    0x10000: "DONT_EXPIRE_PASSWORD",
    0x80000: "TRUSTED_FOR_DELEGATION",            # unconstrained delegation
    0x100000: "NOT_DELEGATED",
    0x400000: "DONT_REQ_PREAUTH",                 # AS-REP roastable
    0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",  # constrained w/ protocol transition
}


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def attr(entry: dict, name: str) -> Any:
    """Case-insensitive single-value attribute lookup across both tools' shapes."""
    attrs = entry.get("attributes") if isinstance(entry.get("attributes"), dict) else entry
    if not isinstance(attrs, dict):
        return None
    low = name.lower()
    for key, value in attrs.items():
        if isinstance(key, str) and key.lower() == low:
            return _first(value)
    return None


def attr_list(entry: dict, name: str) -> list:
    attrs = entry.get("attributes") if isinstance(entry.get("attributes"), dict) else entry
    if not isinstance(attrs, dict):
        return []
    low = name.lower()
    for key, value in attrs.items():
        if isinstance(key, str) and key.lower() == low:
            return list(value) if isinstance(value, list) else [value]
    return []


def dn_of(entry: dict) -> Optional[str]:
    return entry.get("dn") or attr(entry, "distinguishedName")


def decode_uac(value: Any) -> Optional[list[str]]:
    """Decoded UAC flag names, or None when UAC is absent/unparseable (so callers can
    represent the escalation facts as 'unknown' rather than affirmatively False)."""
    try:
        bits = int(value)
    except (TypeError, ValueError):
        return None
    return [name for flag, name in UAC_FLAGS.items() if bits & flag]


def _node_type(entry: dict) -> NodeType:
    classes = {str(c).lower() for c in attr_list(entry, "objectClass")}
    sam_type = attr(entry, "sAMAccountType")
    try:
        sam_type = int(sam_type) if sam_type is not None else None   # tolerate "805306369"
    except (TypeError, ValueError):
        sam_type = None
    if "computer" in classes or sam_type == 805306369:
        return NodeType.COMPUTER
    if "group" in classes or sam_type == 268435456:
        return NodeType.GROUP
    return NodeType.USER


def _domain_sid(object_sid: Optional[str]) -> Optional[str]:
    if isinstance(object_sid, str) and object_sid.startswith("S-1-5-21-") and "-" in object_sid:
        return object_sid.rsplit("-", 1)[0]
    return None


def map_object(graph: AttackGraph, index: IdentityIndex, entry: dict, *,
               source: str) -> Optional[tuple[str, dict]]:
    """Create/merge one node; return (node_id, {dn, memberOf, member, primaryGroupID})
    for a later membership-wiring pass, or None if the entry is unusable."""
    if not isinstance(entry, dict):
        return None
    node_type = _node_type(entry)
    sid = attr(entry, "objectSid")
    sam = attr(entry, "sAMAccountName")
    fqdn = normalize_fqdn(attr(entry, "dNSHostName"))
    name = fqdn or sam or attr(entry, "name") or dn_of(entry)
    if not (sid or name):
        return None
    uac = decode_uac(attr(entry, "userAccountControl"))
    # tri-state: missing/malformed UAC -> 'unknown', never an affirmative False/True
    unknown = uac is None
    props = redact({
        "samaccountname": sam,
        "name": attr(entry, "name"),
        "uac_flags": uac or [],
        "enabled": "unknown" if unknown else ("ACCOUNTDISABLE" not in uac),
        "dont_req_preauth": "unknown" if unknown else ("DONT_REQ_PREAUTH" in uac),  # AS-REP
        "unconstrained_delegation": "unknown" if unknown else ("TRUSTED_FOR_DELEGATION" in uac),
        "constrained_delegation_tt": "unknown" if unknown else ("TRUSTED_TO_AUTH_FOR_DELEGATION" in uac),
        "has_spn": bool(attr_list(entry, "servicePrincipalName")),
        "admincount": attr(entry, "adminCount"),
        "operatingsystem": attr(entry, "operatingSystem"),
        "source_%s" % source: True,
    })
    props = {k: v for k, v in props.items() if v is not None}
    if node_type == NodeType.COMPUTER:
        node = index.resolve_computer(sid=sid, fqdn=fqdn, label=name, properties=props,
                                      metadata={"source_format": source})
    else:
        node = index.resolve_principal(sid=sid, name=name, node_type=node_type,
                                       properties=props, metadata={"source_format": source})
    return node.id, {
        "dn": (dn_of(entry) or "").lower() or None,
        "memberOf": [d.lower() for d in attr_list(entry, "memberOf")],
        "member": [d.lower() for d in attr_list(entry, "member")],
        "primaryGroupID": attr(entry, "primaryGroupID"),
        "domain_sid": _domain_sid(sid),
    }


def wire_membership(graph: AttackGraph, mapped: list[tuple[str, dict]], index=None) -> int:
    """Second pass: MEMBER_OF edges from memberOf / member / primaryGroupID by DN/SID.

    The primary group is resolved through ``index`` by SID when available, so it joins a
    group that BloodHound already created under a ``bloodhound:<SID>`` identifier (diff
    review round-2 finding 6); it falls back to a bare-SID node lookup otherwise."""
    by_dn = {info["dn"]: node_id for node_id, info in mapped if info.get("dn")}
    edges = 0
    for node_id, info in mapped:
        for group_dn in info.get("memberOf", []):
            gid = by_dn.get(group_dn)
            if gid and graph.add_edge(node_id, gid, EdgeType.MEMBER_OF, label="memberOf"):
                edges += 1
        for member_dn in info.get("member", []):
            mid = by_dn.get(member_dn)
            if mid and graph.add_edge(mid, node_id, EdgeType.MEMBER_OF, label="member"):
                edges += 1
        # primary group membership (expressed only via primaryGroupID + domain SID)
        pgid, dsid = info.get("primaryGroupID"), info.get("domain_sid")
        if pgid is not None and dsid:
            group_sid = f"{dsid}-{pgid}"
            gid = None
            if index is not None:
                gid = index._live(index._by_sid.get(group_sid))   # joins BloodHound groups
            if gid is None:
                g = graph.get_node_by_identifier(NodeType.GROUP, group_sid)
                gid = g.id if g else None
            if gid and graph.add_edge(node_id, gid, EdgeType.MEMBER_OF, label="primaryGroup"):
                edges += 1
    return edges
