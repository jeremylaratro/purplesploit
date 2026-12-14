"""Offline BloodHound AD collector interchange, legacy v5 and CE v6 subset.

Import accepts a collector {meta: {type}, data: [...]} envelope, a list of
envelopes, a mapping of type to envelope, a JSON file, or a directory of JSON
files. Legacy envelopes with an array named after meta.type are also accepted.
Supported objects: users, groups, computers, domains, OUs, GPOs, containers.
Supported relations:
Members/PrimaryGroupSID, Sessions/PrivilegedSessions/RegistrySessions,
LocalAdmins (and CE LocalGroups named Administrators or SID ending -544),
domain Trusts, and Aces. MemberOf is principal->group, AdminTo is
principal->computer, HasSession is computer->user, TrustedBy is trusted
domain->trusting domain. ACL_RIGHT is principal->object, with every distinct
right preserved in ``acl_entries``; it is candidate path evidence, not proof
that an exploit succeeded.
References with a known type create placeholders, updated by later imports.
Unknown object types/records are retained in graph.metadata for inspection.

Export retains the original four object types and relationship subset. ACL
rights and additional object types remain available in generic graph JSON/CSV;
this importer does not claim OpenGraph or full collector export parity.
Raw IDs/types and synthetic stable observation IDs retain source provenance.
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from zipfile import ZipFile

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType

# A well-formed Windows SID (numeric revision/authority/subauthorities). The SID-history fallback
# only mints a placeholder for a real SID, so a junk identifier cannot become a tier-0 node.
_SID_RE = re.compile(r"S-1-\d+(?:-\d+)+\Z")


def _looks_like_sid(value: str) -> bool:
    return bool(_SID_RE.match(value))


OBJECT_TYPES = {"users": NodeType.USER, "groups": NodeType.GROUP,
                "computers": NodeType.COMPUTER, "domains": NodeType.DOMAIN}
IMPORT_TYPES = {**OBJECT_TYPES, "ous": NodeType.RESOURCE,
                "gpos": NodeType.POLICY, "containers": NodeType.RESOURCE}
RAW_TYPES = {"ous": "OU", "gpos": "GPO", "containers": "Container"}
REFERENCE_TYPES = {kind.value: kind for kind in OBJECT_TYPES.values()}
REFERENCE_TYPES.update({"ou": NodeType.RESOURCE, "gpo": NodeType.POLICY,
                        "container": NodeType.RESOURCE})


def _envelopes(source: Any):
    if isinstance(source, Path) or isinstance(source, str) and not source.lstrip().startswith(("{", "[")):
        path = Path(source)
        if path.is_dir():
            for child in sorted(path.glob("*.json")):
                yield from _envelopes(child)
        elif path.suffix.lower() == ".zip":
            # Collector archives are consumed in memory. Bound each member to
            # avoid decompressing an unexpectedly large file into the process.
            with ZipFile(path) as archive:
                for member in sorted(archive.infolist(), key=lambda item: item.filename):
                    if member.is_dir() or not member.filename.lower().endswith(".json"):
                        continue
                    if member.file_size > 64 * 1024 * 1024:
                        raise ValueError("BloodHound JSON member exceeds 64 MiB")
                    with archive.open(member) as stream:
                        payload = stream.read(64 * 1024 * 1024 + 1)
                    if len(payload) > 64 * 1024 * 1024:
                        raise ValueError("BloodHound JSON member exceeds 64 MiB")
                    yield from _envelopes(json.loads(payload.decode("utf-8-sig")))
        else:
            yield from _envelopes(json.loads(path.read_text(encoding="utf-8-sig")))
    elif isinstance(source, str):
        yield from _envelopes(json.loads(source))
    elif isinstance(source, list):
        for item in source:
            yield from _envelopes(item)
    elif isinstance(source, dict):
        if "meta" in source:
            yield source
        else:
            for kind, value in source.items():
                if isinstance(value, list):
                    yield {"meta": {"type": kind}, "data": value}
                elif isinstance(value, dict):
                    yield from _envelopes(value)
    else:
        raise ValueError("Expected a BloodHound collector envelope or JSON path")


def _rows(value):
    if isinstance(value, dict):
        value = value.get("Results", [])
    return value if isinstance(value, list) else []


def import_bloodhound(source: Any, graph: AttackGraph | None = None) -> AttackGraph:
    """Merge supported records idempotently; preserve unknown records in metadata."""
    graph = graph if graph is not None else AttackGraph()
    report = graph.metadata.setdefault("bloodhound", {"unsupported_records": []})
    index = {node.metadata["raw_source_id"]: node for node in graph.nodes.values()
             if node.metadata.get("raw_source_id") and node.metadata.get("source_format") == "bloodhound"}
    pending = []

    def unsupported(kind, record):
        value = {"type": kind, "record": record}
        if value not in report["unsupported_records"]:
            report["unsupported_records"].append(value)

    def put(raw_id, node_type, properties=None, provenance=None, placeholder=False,
            raw_type=None):
        properties = properties or {}
        if raw_type is None and str(raw_id) in index:
            raw_type = index[str(raw_id)].metadata.get("raw_source_type")
        metadata = {"source_format": "bloodhound", "raw_source_id": str(raw_id),
                    "raw_source_type": raw_type or node_type.value.capitalize(),
                    "placeholder": placeholder}
        metadata.update(provenance or {})
        node = graph.add_node(node_type, properties.get("name") or str(raw_id),
                              identifier=f"bloodhound:{raw_id}", properties=properties, metadata=metadata)
        if not placeholder:
            node.label = properties.get("name") or node.label
        index[str(raw_id)] = node
        return node

    def reference(value, default=None, provenance=None):
        if isinstance(value, str):
            raw_id, node_type = value, default
        elif isinstance(value, dict):
            raw_id = value.get("ObjectIdentifier") or value.get("MemberId")
            raw_type = value.get("ObjectType") or value.get("MemberType")
            node_type = REFERENCE_TYPES.get(str(raw_type).lower()) if raw_type else default
        else:
            return None
        if not raw_id:
            return None
        if raw_id in index:
            node = index[raw_id]
            # Reference evidence contributes to existing endpoint provenance too.
            return put(raw_id, node.node_type, provenance=provenance,
                       placeholder=node.metadata.get("placeholder", False))
        if node_type is None:
            unsupported("reference", value)
            return None
        return put(raw_id, node_type, provenance=provenance, placeholder=True)

    for envelope in _envelopes(source):
        kind = str(envelope.get("meta", {}).get("type", "")).lower()
        for record in _rows(envelope.get("data", envelope.get(kind, []))):
            if not isinstance(record, dict) or kind not in IMPORT_TYPES or not record.get("ObjectIdentifier"):
                unsupported(kind, record)
                continue
            raw_id = str(record["ObjectIdentifier"])
            digest = hashlib.sha256(json.dumps([kind, record], sort_keys=True).encode()).hexdigest()
            provenance = {"source_observation_ids": [f"bloodhound:{digest}"],
                          "source_records": [{"id": raw_id, "type": kind,
                                              "version": envelope.get("meta", {}).get("version")} ]}
            node = put(raw_id, IMPORT_TYPES[kind], record.get("Properties"), provenance,
                       raw_type=RAW_TYPES.get(kind))
            pending.append((node, record, provenance))

    for node, record, provenance in pending:
        def link(source_node, target_node, kind, extras=None):
            if source_node and target_node:
                graph.add_edge(source_node.id, target_node.id, kind,
                               properties={**provenance, **(extras or {})})

        primary = record.get("PrimaryGroupSID")
        if primary:
            link(node, reference(primary, NodeType.GROUP, provenance), EdgeType.MEMBER_OF)
        if node.node_type == NodeType.GROUP:
            for member in _rows(record.get("Members", [])):
                link(reference(member, provenance=provenance), node, EdgeType.MEMBER_OF)
        if node.node_type == NodeType.COMPUTER:
            for field in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
                for session in _rows(record.get(field, [])):
                    if not isinstance(session, dict):
                        unsupported(field, session)
                        continue
                    computer = reference(session.get("ComputerSID") or node.metadata["raw_source_id"],
                                         NodeType.COMPUTER, provenance)
                    user = reference(session.get("UserSID"), NodeType.USER, provenance)
                    link(computer, user, EdgeType.HAS_SESSION)
            for member in _rows(record.get("LocalAdmins", [])):
                link(reference(member, provenance=provenance), node, EdgeType.ADMIN_TO)
            for group in _rows(record.get("LocalGroups", [])):
                if not isinstance(group, dict):
                    continue
                name = str(group.get("Name", "")).rsplit("\\", 1)[-1].lower()
                sid = str(group.get("ObjectIdentifier", ""))
                if name == "administrators" or sid.endswith("-544"):
                    for member in _rows(group.get("Results", group.get("Members", []))):
                        link(reference(member, provenance=provenance), node, EdgeType.ADMIN_TO)
        if node.node_type == NodeType.DOMAIN:
            for trust in _rows(record.get("Trusts", [])):
                if not isinstance(trust, dict) or not trust.get("TargetDomainSid"):
                    unsupported("trust", trust)
                    continue
                target = reference(trust["TargetDomainSid"], NodeType.DOMAIN, provenance)
                direction = str(trust.get("TrustDirection", "")).lower()
                if direction in {"1", "inbound", "3", "bidirectional"}:
                    link(node, target, EdgeType.TRUSTED_BY, {"trust": trust})
                if direction in {"2", "outbound", "3", "bidirectional"}:
                    link(target, node, EdgeType.TRUSTED_BY, {"trust": trust})
                if direction not in {"1", "2", "3", "inbound", "outbound", "bidirectional"}:
                    unsupported("trust_direction", trust)
        for ace in _rows(record.get("Aces", [])):
            if not isinstance(ace, dict):
                unsupported("ace", ace)
                continue
            sid, right = ace.get("PrincipalSID"), ace.get("RightName")
            principal_type = str(ace.get("PrincipalType", "")).lower()
            if not isinstance(sid, str) or not isinstance(right, str) or not sid or not right:
                unsupported("ace", ace)
                continue
            principal = reference({"ObjectIdentifier": sid, "ObjectType": principal_type},
                                  provenance=provenance)
            if principal is None:
                unsupported("ace", ace)
                continue
            link(principal, node, EdgeType.ACL_RIGHT,
                 {"acl_entries": [{"right": right,
                                   "is_inherited": ace.get("IsInherited") is True}]})

        def relationship_reference(value, default=None, allowed=None):
            if isinstance(value, dict):
                raw_id = value.get("ObjectIdentifier") or value.get("MemberId")
            elif isinstance(value, str):
                raw_id = value
            else:
                return None
            if not isinstance(raw_id, str) or not raw_id:
                return None
            # Endpoint-type constraint, enforced BEFORE reference() can create a placeholder: a
            # delegation/act/sMSA/SID-history edge must point at a real principal, never a
            # group/domain/OU. Gating only after the fact would leave a stray tier-0 placeholder
            # polluting classification (review MED 3/5).
            if allowed is not None:
                declared = None
                if isinstance(value, dict):
                    raw_type = value.get("ObjectType") or value.get("MemberType")
                    declared = REFERENCE_TYPES.get(str(raw_type).lower()) if raw_type else None
                # A field that authoritatively declares a disallowed endpoint type is rejected
                # even when an earlier (possibly wrong) placeholder typed this SID otherwise --
                # otherwise a USER placeholder could launder a Group-declared delegation edge.
                if declared is not None and declared not in allowed:
                    return None
                # When we would mint a brand-new placeholder, reject a disallowed type up front.
                if raw_id not in index:
                    would_create = declared if declared is not None else default
                    if would_create is not None and would_create not in allowed:
                        return None
            resolved = reference(value, default=default, provenance=provenance)
            if resolved is None and default is not None and _looks_like_sid(raw_id):
                # The declared ObjectType was unresolvable (e.g. SharpHound's "Base" for an
                # uncollected foreign principal). Re-resolve by the bare SID with the default
                # type so a placeholder is created and RID-based tier-0 classification can still
                # flag it -- a foreign Enterprise/Domain-Admins SID in sidHistory must not be
                # silently dropped (review HIGH 3). Gated on a real SID shape so a junk
                # identifier (e.g. "S-1-5-NOT-A-SID-512") cannot mint a false tier-0 node.
                resolved = reference(raw_id, default=default, provenance=provenance)
            if resolved is not None and allowed is not None and resolved.node_type not in allowed:
                return None
            return resolved

        _ACCOUNT = {NodeType.USER, NodeType.COMPUTER}
        _PRINCIPAL = {NodeType.USER, NodeType.COMPUTER, NodeType.GROUP}
        if node.node_type in _ACCOUNT:
            for delegated in _rows(record.get("AllowedToDelegate", [])):
                link(node, relationship_reference(delegated, allowed=_ACCOUNT),
                     EdgeType.ALLOWED_TO_DELEGATE)
            # SID history: the typed array AND Properties.sidhistory (the only place
            # bloodhound-python records it), deduped. An unresolved foreign SID still becomes
            # a placeholder so RID-based Tier-0 classification can flag it (review HIGH 3).
            sid_history_values = list(_rows(record.get("HasSIDHistory", [])))
            sid_history_values += list(_rows((record.get("Properties") or {}).get("sidhistory", [])))
            seen_sid_history: set[str] = set()
            for sid_history in sid_history_values:
                ref = relationship_reference(sid_history, default=NodeType.USER, allowed=_PRINCIPAL)
                if ref is None or ref.id in seen_sid_history:
                    continue
                seen_sid_history.add(ref.id)
                link(node, ref, EdgeType.HAS_SID_HISTORY)
        if node.node_type == NodeType.COMPUTER:
            for principal in _rows(record.get("AllowedToAct", [])):
                link(relationship_reference(principal, allowed=_ACCOUNT), node,
                     EdgeType.ALLOWED_TO_ACT)
            for managed_account in _rows(record.get("DumpSMSAPassword", [])):
                link(node, relationship_reference(managed_account, default=NodeType.USER, allowed=_ACCOUNT),
                     EdgeType.DUMP_SMSA_PASSWORD)
    return graph


def export_bloodhound(graph: AttackGraph, version: int = 5) -> dict[str, dict]:
    """Return per-type collector envelopes for the subset described above.

    Only supported relations are emitted. Missing session/local-admin collection
    is marked Collected=False; the exporter never claims empty collection ran.
    Native graph properties/provenance remain in generic JSON/CSV exports.
    """
    if version not in {5, 6}:
        raise ValueError("Supported BloodHound collector versions are 5 and 6")
    result = {kind: {"data": [], "meta": {"type": kind, "count": 0, "version": version}}
              for kind in OBJECT_TYPES}
    exported = {}
    for node in sorted(graph.nodes.values(), key=lambda item: item.id):
        if node.node_type not in OBJECT_TYPES.values() or node.metadata.get("source_format") != "bloodhound":
            continue
        raw_id = node.metadata.get("raw_source_id")
        if not raw_id:
            continue
        record = {"ObjectIdentifier": raw_id, "Properties": {**node.properties, "name": node.label},
                  "Aces": [], "IsDeleted": False, "IsACLProtected": False}
        if node.node_type == NodeType.GROUP:
            record["Members"] = []
        if node.node_type == NodeType.COMPUTER:
            record.update({field: {"Results": [], "Collected": False, "FailureReason": None}
                           for field in ("Sessions", "PrivilegedSessions", "RegistrySessions", "LocalAdmins")})
            record.update(PrimaryGroupSID=None, AllowedToDelegate=[], AllowedToAct=[],
                          DumpSMSAPassword=[], HasSIDHistory=[], Status=None)
        if node.node_type == NodeType.USER:
            record.update(PrimaryGroupSID=None, AllowedToDelegate=[], HasSIDHistory=[], SPNTargets=[])
        if node.node_type == NodeType.DOMAIN:
            record.update(Trusts=[], Links=[], ChildObjects=[], GPOChanges={})
        kind = next(kind for kind, node_type in OBJECT_TYPES.items() if node_type == node.node_type)
        result[kind]["data"].append(record)
        exported[node.id] = record
    for edge in sorted(graph.edges.values(), key=lambda item: item.id):
        if edge.source_id not in exported or edge.target_id not in exported:
            continue
        source, target = exported[edge.source_id], exported[edge.target_id]
        source_type = graph.nodes[edge.source_id].node_type
        if edge.edge_type == EdgeType.MEMBER_OF and "Members" in target:
            target["Members"].append({"ObjectIdentifier": source["ObjectIdentifier"],
                                      "ObjectType": source_type.value.capitalize()})
        elif edge.edge_type == EdgeType.ADMIN_TO and "LocalAdmins" in target:
            target["LocalAdmins"]["Results"].append({"ObjectIdentifier": source["ObjectIdentifier"],
                                                     "ObjectType": source_type.value.capitalize()})
            target["LocalAdmins"]["Collected"] = True
        elif edge.edge_type == EdgeType.HAS_SESSION and "Sessions" in source:
            source["Sessions"]["Results"].append({"ComputerSID": source["ObjectIdentifier"],
                                                  "UserSID": target["ObjectIdentifier"]})
            source["Sessions"]["Collected"] = True
        elif edge.edge_type == EdgeType.TRUSTED_BY and "Trusts" in source:
            source["Trusts"].append({**edge.properties.get("trust", {}),
                                     "TargetDomainSid": target["ObjectIdentifier"],
                                     "TargetDomainName": target["Properties"].get("name", ""),
                                     "TrustDirection": "Inbound"})
    for envelope in result.values():
        envelope["meta"]["count"] = len(envelope["data"])
    return result
