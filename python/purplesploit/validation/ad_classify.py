"""AD node classification for escalation search (design S2, cyber review finding 2).

Three INDEPENDENT facts, never conflated: ``controlled`` (we hold creds / a session --
the search's only valid start), ``high_value`` (Tier Zero and sensitive infrastructure --
a target, never auto-seeded as a start), and ``operator_target`` (explicitly named). This
replaces the earlier scheme where DOMAIN_ADMIN was both a start and a target.
"""
from __future__ import annotations

import re
from typing import Iterable

from purplesploit.core.attack_graph import AttackGraph, NodeStatus, NodeType

# A well-formed Windows SID: revision + identifier authority + at least one subauthority, all
# numeric (S-1-5-21-<a>-<b>-<c>-<rid>). Used so that only a real SID can carry a tier-0 RID -- a
# crafted identifier like "S-1-5-NOT-A-SID-512" must not be mis-classified (cyber review).
_SID_RE = re.compile(r"S-1-\d+(?:-\d+)+\Z")


def _looks_like_sid(value: str) -> bool:
    return bool(_SID_RE.match(value))


# Tier-Zero / high-value well-known RIDs (suffix of the object SID).
_TIER0_RIDS = {
    "-500", "-502",                                     # Administrator, krbtgt
    "-512", "-519", "-518", "-516", "-521", "-498",   # DA, EA, SchemaA, DCs, RODCs, Ent RODCs
    "-544", "-548", "-549", "-550", "-551",            # Administrators, Account/Server/Print/Backup Operators
    "-526", "-527",                                     # Key Admins, Enterprise Key Admins
    "-517",                                             # Cert Publishers
}
_TIER0_NAME_HINTS = (
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "domain controllers", "account operators", "backup operators", "server operators",
    "print operators", "key admins", "enterprise key admins", "cert publishers",
    "read-only domain controllers", "dnsadmins", "group policy creator owners",
)


def _ids_of(node) -> set[str]:
    out = {node.label.lower()} if node.label else set()
    for key in ("name", "samaccountname", "objectid", "objectsid"):
        v = node.properties.get(key)
        if isinstance(v, str):
            out.add(v.lower())
    sid = node.metadata.get("raw_source_id")
    if isinstance(sid, str):
        out.add(sid.lower())
    for sid in node.metadata.get("aliases", {}).get("sids", []):
        out.add(str(sid).lower())
    return out


def _object_sids(node) -> list[str]:
    """All SIDs for the node: primary + the identity-index alias SIDs where ldapdomaindump/
    bloodyAD nodes keep theirs (Claude audit defect 8)."""
    out = []
    for v in (node.metadata.get("raw_source_id"), node.properties.get("objectid"),
              node.properties.get("objectsid")):
        if v:
            out.append(str(v))
    out.extend(str(s) for s in node.metadata.get("aliases", {}).get("sids", []))
    return out


def _is_high_value(node) -> tuple[bool, str]:
    sids = _object_sids(node)
    # Only a well-formed SID can carry a tier-0 RID, so a junk identifier that merely ends in
    # e.g. "-512" (even one shaped like "S-1-5-NOT-A-SID-512") cannot be mis-classified.
    if any(_looks_like_sid(sid) and sid.endswith(rid) for sid in sids for rid in _TIER0_RIDS):
        return True, "tier0-rid"
    # EXACT name match (strip UPN domain / NETBIOS prefix), GROUP-type only -- substring
    # matching flagged ordinary accounts like "Domain Admins Audit" (cyber review MEDIUM 6).
    raw = str(node.properties.get("name") or node.label or "")
    short = raw.split("@")[0].split("\\")[-1].strip().lower()
    if node.node_type == NodeType.GROUP and short in _TIER0_NAME_HINTS:
        return True, "tier0-name"
    admincount = node.properties.get("admincount")
    if admincount in (1, "1", True):
        return True, "admincount"
    if node.properties.get("highvalue") in (True, "true", "True"):
        return True, "bloodhound-highvalue"
    if node.node_type == NodeType.COMPUTER and (
            node.properties.get("is_dc") or node.properties.get("isdc")):   # BloodHound key is 'isdc'
        return True, "domain-controller"
    return False, ""


def classify(graph: AttackGraph, controlled: Iterable[str] = (),
             operator_targets: Iterable[str] = ()) -> dict:
    """Tag nodes with controlled / high_value / operator_target. Returns id sets + counts."""
    controlled_keys = {str(c).lower() for c in controlled}
    target_keys = {str(t).lower() for t in operator_targets}
    result = {"controlled": set(), "high_value": set(), "operator_target": set()}

    for node in graph.nodes.values():
        if node.metadata.get("merged_into"):
            continue
        ids = _ids_of(node)
        is_controlled = bool(ids & controlled_keys)
        is_optarget = bool(ids & target_keys)
        is_hv, reason = _is_high_value(node)

        if is_controlled:
            node.properties["controlled"] = True
            node.status = NodeStatus.COMPROMISED
            result["controlled"].add(node.id)
        if is_hv:
            node.properties["high_value"] = True
            node.properties.setdefault("high_value_reason", reason)
            result["high_value"].add(node.id)
        if is_optarget:
            node.properties["operator_target"] = True
            result["operator_target"].add(node.id)
        # mark TARGET status for non-controlled high-value / operator targets
        if (is_hv or is_optarget) and not is_controlled and node.status != NodeStatus.COMPROMISED:
            node.status = NodeStatus.TARGET

    return {
        "controlled": sorted(result["controlled"]),
        "high_value": sorted(result["high_value"]),
        "operator_target": sorted(result["operator_target"]),
        "counts": {k: len(v) for k, v in result.items()},
    }
