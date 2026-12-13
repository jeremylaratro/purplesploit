"""ldapdomaindump (domain_*.json) -> AD graph importer (design G1).

ldapdomaindump writes one JSON array per object class (domain_users.json,
domain_groups.json, domain_computers.json, domain_policy.json, domain_trusts.json),
each element an LDAP object. This importer merges users/groups/computers into the shared
canonical graph via the IdentityIndex (joining BloodHound/aranum by SID/FQDN), carries
UAC-derived escalation flags, and wires MEMBER_OF. ACL/SD parsing is left to the richer
BloodHound path; ldapdomaindump corroborates objects + membership + UAC.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from purplesploit.core.attack_graph import AttackGraph
from .ad_identity import IdentityIndex
from .ldap_objects import map_object, wire_membership

_OBJECT_FILES = ("domain_users.json", "domain_groups.json", "domain_computers.json")


def _load_arrays(source) -> list[list]:
    path = Path(source)
    arrays = []
    files = []
    if path.is_dir():
        files = [path / name for name in _OBJECT_FILES if (path / name).is_file()]
        if not files:  # fall back to any domain_*.json
            files = sorted(path.glob("domain_*.json"))
    elif path.is_file():
        files = [path]
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(data, list):
            arrays.append(data)
    return arrays


def import_ldapdomaindump(source, graph: Optional[AttackGraph] = None,
                          index: Optional[IdentityIndex] = None) -> AttackGraph:
    """Merge ldapdomaindump JSON output at ``source`` (dir or file) into the graph."""
    graph = graph if graph is not None else AttackGraph()
    index = index if index is not None else IdentityIndex(graph)
    mapped = []
    for array in _load_arrays(source):
        for entry in array:
            result = map_object(graph, index, entry, source="ldapdomaindump")
            if result is not None:
                mapped.append(result)
    wire_membership(graph, mapped, index)
    return graph
