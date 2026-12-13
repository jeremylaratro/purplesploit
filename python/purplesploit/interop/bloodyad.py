"""bloodyAD output -> AD graph importer (design G2).

bloodyAD is a surgical AD read/write tool. Two reliable, high-value ingestion paths:

* ``bloodyAD ... get writable --bh`` emits a **BloodHound-compatible zip** — routed
  straight through the existing `import_bloodhound` (full ACE fidelity, no bespoke
  parsing). This is the recommended path for writable-object/escalation-edge discovery.
* ``bloodyAD --json get object|children|membership`` emits structured JSON LDAP objects
  — parsed with the shared LDAP-object mapper into nodes + MEMBER_OF, joining the
  canonical graph by SID/FQDN.

No fragile free-text parsing. All values are redacted (design F9).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from purplesploit.core.attack_graph import AttackGraph
from .ad_identity import IdentityIndex
from .ldap_objects import map_object, wire_membership


def _looks_like_bloodhound(source) -> bool:
    if isinstance(source, (list, dict)):   # in-memory bloodyAD --json is never a BH zip
        return False
    try:
        path = Path(source)
    except TypeError:
        return False
    if path.suffix.lower() == ".zip":
        return True
    if path.is_dir():
        return any(p.name.lower().endswith(".json") for p in path.glob("*.json")) and \
            not (path / "domain_users.json").exists()
    return False


def _json_entries(source) -> list:
    """Normalize bloodyAD --json output to a list of LDAP-object dicts.

    Accepts a dict keyed by DN ({dn: {attrs}}), a bare list of objects, or a single
    object (in-memory or a file path). A DN key is injected as ``distinguishedName`` so
    DN-based memberOf/member relations survive (diff review MEDIUM 7). Malformed/empty
    JSON yields [] rather than raising.
    """
    if isinstance(source, (list, dict)):
        data = source
    else:
        try:
            path = Path(source)
        except TypeError:
            return []
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return []
    if isinstance(data, dict):
        values = list(data.values())
        if values and all(isinstance(v, dict) for v in values):
            # {DN: attr-bag}: carry the DN key into each object if absent
            out = []
            for dn, obj in data.items():
                obj = dict(obj)
                if isinstance(dn, str) and not (obj.get("distinguishedName") or obj.get("dn")):
                    obj["distinguishedName"] = dn
                out.append(obj)
            return out
        return [data]
    if isinstance(data, list):
        return data
    return []


def import_bloodyad(source, graph: Optional[AttackGraph] = None,
                    index: Optional[IdentityIndex] = None,
                    *, as_bloodhound: Optional[bool] = None) -> AttackGraph:
    """Merge bloodyAD output into the graph.

    ``as_bloodhound`` forces the BloodHound-zip path; by default it is auto-detected
    (``.zip`` or a BloodHound collector dir), else the ``--json`` object path is used.
    """
    graph = graph if graph is not None else AttackGraph()
    index = index if index is not None else IdentityIndex(graph)
    use_bh = as_bloodhound if as_bloodhound is not None else _looks_like_bloodhound(source)
    if use_bh:
        from .bloodhound import import_bloodhound
        return import_bloodhound(source, graph)
    mapped = []
    for entry in _json_entries(source):
        result = map_object(graph, index, entry, source="bloodyad")
        if result is not None:
            mapped.append(result)
    wire_membership(graph, mapped, index)
    return graph
