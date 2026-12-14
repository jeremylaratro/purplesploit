"""Canonical AD entity/alias index (design F8; diff review HIGH 3 & 4, MEDIUM 8).

`AttackGraph` node ids embed the node type and BloodHound keys computers as
``bloodhound:<SID>``, so the same machine/principal from BloodHound, ldapdomaindump,
bloodyAD and aranum never merges on its own -- and the host/service overlay never joins
the ACLs it exists to enrich.

This index is the single creation point for AD computers/principals. Identity rules:
  * **SID is authoritative.** Two records with different non-null SIDs are different
    entities and are never merged, even on a shared/recycled FQDN or a reused IP.
  * **FQDN/name is secondary, IP is weak.** They bridge a SID-only node and a name-only
    node (real cross-source join), but a weak-key match whose node has a *conflicting*
    SID is rejected (prevents false merges on recycled names / reused IPs).
  * A record that bridges two already-separate nodes triggers a real merge (``_absorb``):
    both incoming and outgoing edges move to the canonical node and the orphan is
    physically removed, so the serialized graph is genuinely de-duplicated.
Identity equivalence is an index relationship, never a traversable attack edge.
"""
from __future__ import annotations

from typing import Optional

from purplesploit.core.attack_graph import AttackGraph, GraphNode, NodeType


def normalize_fqdn(value: Optional[str]) -> Optional[str]:
    if not isinstance(value, str):
        return None
    name = value.strip().rstrip(".").lower()
    return name or None


class IdentityIndex:
    def __init__(self, graph: AttackGraph):
        self.graph = graph
        self._by_sid: dict[str, str] = {}
        self._by_name: dict[str, str] = {}   # normalized FQDN (computer) or name (principal)
        self._by_ip: dict[str, str] = {}

    # ---- internals ------------------------------------------------------------
    def _live(self, node_id: Optional[str]) -> Optional[str]:
        """Follow merged_into pointers to the canonical live node (loop-guarded)."""
        seen: set[str] = set()
        while node_id is not None and node_id not in seen:
            seen.add(node_id)
            node = self.graph.nodes.get(node_id)
            if node is None:
                return None
            nxt = node.metadata.get("merged_into")
            if not nxt:
                return node_id
            node_id = nxt
        return None  # cycle or dangling

    def _node_sids(self, node: GraphNode) -> set[str]:
        return set(node.metadata.get("aliases", {}).get("sids", []))

    def _remove_edge(self, edge_id: str) -> None:
        edge = self.graph.edges.pop(edge_id, None)
        if edge is None:
            return
        self.graph._edges_by_source.get(edge.source_id, set()).discard(edge_id)
        self.graph._edges_by_target.get(edge.target_id, set()).discard(edge_id)
        self.graph._edges_by_type.get(edge.edge_type, set()).discard(edge_id)

    def _absorb(self, keep_id: str, drop_id: str) -> None:
        if keep_id == drop_id:
            return
        keep, drop = self.graph.nodes.get(keep_id), self.graph.nodes.get(drop_id)
        if keep is None or drop is None:
            return
        for key, value in drop.properties.items():
            keep.properties.setdefault(key, value)
        # reattach BOTH directions, then remove the orphan's edges
        for edge in list(self.graph.get_edges_from(drop_id)):
            self.graph.add_edge(keep_id, edge.target_id, edge.edge_type,
                                label=edge.label, weight=edge.weight, properties=dict(edge.properties))
            self._remove_edge(edge.id)
        for edge in list(self.graph.get_edges_to(drop_id)):
            self.graph.add_edge(edge.source_id, keep_id, edge.edge_type,
                                label=edge.label, weight=edge.weight, properties=dict(edge.properties))
            self._remove_edge(edge.id)
        # physically remove the orphan so it never serializes
        self.graph.nodes.pop(drop_id, None)
        self.graph._nodes_by_type.get(drop.node_type, set()).discard(drop_id)
        # repoint any index entries from drop -> keep
        for table in (self._by_sid, self._by_name, self._by_ip):
            for k, v in list(table.items()):
                if v == drop_id:
                    table[k] = keep_id
        keep.metadata.setdefault("aliases", {"sids": [], "names": [], "ips": []})

    def _register(self, node_id: str, sid, name, ip) -> None:
        node = self.graph.nodes.get(node_id)
        aliases = node.metadata.setdefault("aliases", {"sids": [], "names": [], "ips": []}) if node else None
        for value, table, bucket in ((str(sid) if sid else None, self._by_sid, "sids"),
                                     (normalize_fqdn(name) or name, self._by_name, "names"),
                                     (str(ip) if ip else None, self._by_ip, "ips")):
            if not value:
                continue
            table[value] = node_id
            if aliases is not None and value not in aliases.get(bucket, []):
                aliases.setdefault(bucket, []).append(value)

    def _candidates(self, sid, name, ip) -> list[str]:
        out: list[str] = []
        for key, table in ((str(sid) if sid else None, self._by_sid),
                           (normalize_fqdn(name) or name, self._by_name),
                           (str(ip) if ip else None, self._by_ip)):
            if key and key in table:
                live = self._live(table[key])
                if live and live not in out:
                    out.append(live)
        return out

    def _resolve(self, *, node_type, sid, name, ip, label, properties, metadata) -> GraphNode:
        want_sid = str(sid) if sid else None
        # candidates, dropping any whose SID conflicts with a provided SID (different machine)
        candidates = []
        for nid in self._candidates(sid, name, ip):
            node = self.graph.nodes.get(nid)
            if node is None:
                continue
            node_sids = self._node_sids(node)
            if want_sid and node_sids and want_sid not in node_sids:
                continue  # recycled name / reused IP on a different SID -> not a match
            candidates.append(nid)

        # A SID-less record (e.g. an aranum host by fqdn+ip) must not BRIDGE two candidates
        # that carry different non-null SIDs -- they are different machines, and merging
        # them fabricates paths (Claude audit defect 17). Keep only candidates compatible
        # with a single SID: if the matches disagree on SID, attach to just one.
        if not want_sid and len(candidates) > 1:
            sid_groups = {}
            for nid in candidates:
                for s in (self._node_sids(self.graph.nodes[nid]) or {None}):
                    sid_groups.setdefault(s, nid)
            distinct_sids = {s for s in sid_groups if s is not None}
            if len(distinct_sids) > 1:
                # ambiguous: pick one deterministically, do NOT absorb the others
                canonical = sorted(candidates)[0]
                node = self.graph.nodes[canonical]
                if properties:
                    for k, v in properties.items():
                        node.properties.setdefault(k, v)
                # register only the keys that point at THIS node (don't steal the others')
                reg_name = name if self._live(self._by_name.get(normalize_fqdn(name) or name)) == canonical else None
                reg_ip = ip if self._live(self._by_ip.get(str(ip) if ip else "")) == canonical else None
                self._register(canonical, None, reg_name, reg_ip)
                return node

        if candidates:
            # canonical = a SID-bearing candidate if any, else the first (deterministic)
            canonical = next((c for c in candidates if self._node_sids(self.graph.nodes[c])), candidates[0])
            for other in candidates:
                if other != canonical:
                    self._absorb(canonical, other)
            node = self.graph.nodes[canonical]
            if properties:
                for k, v in properties.items():
                    node.properties.setdefault(k, v)
            self._register(canonical, sid, name, ip)
            return node

        identifier = want_sid or (normalize_fqdn(name) or name) or (str(ip) if ip else label)
        node = self.graph.add_node(node_type, label or identifier, identifier=identifier,
                                   properties=properties, metadata=metadata)
        self._register(node.id, sid, name, ip)
        return node

    # ---- public ---------------------------------------------------------------
    def resolve_computer(self, *, sid=None, fqdn=None, ip=None, label=None,
                         properties=None, metadata=None) -> GraphNode:
        node_type = NodeType.COMPUTER if (sid or fqdn) else NodeType.HOST
        label = label or normalize_fqdn(fqdn) or (str(ip) if ip else (str(sid) if sid else None))
        node = self._resolve(node_type=node_type, sid=sid, name=fqdn, ip=ip, label=label,
                             properties=properties, metadata=metadata)
        # upgrade an IP-only HOST to a COMPUTER once an AD identity appears
        if node.node_type == NodeType.HOST and (sid or fqdn):
            node.node_type = NodeType.COMPUTER
            self.graph._nodes_by_type[NodeType.HOST].discard(node.id)
            self.graph._nodes_by_type[NodeType.COMPUTER].add(node.id)
        return node

    def resolve_principal(self, *, sid=None, name=None, node_type=NodeType.USER,
                          properties=None, metadata=None) -> GraphNode:
        return self._resolve(node_type=node_type, sid=sid, name=name, ip=None,
                             label=name, properties=properties, metadata=metadata)

    def adopt_existing(self, node_types=(NodeType.COMPUTER, NodeType.USER, NodeType.GROUP)) -> int:
        """Register nodes already in the graph (e.g. created by `import_bloodhound`, which
        bypasses this index) so later sources join them instead of duplicating."""
        adopted = 0
        for node in list(self.graph.nodes.values()):
            if node.node_type not in node_types or node.metadata.get("merged_into"):
                continue
            sid = (node.metadata.get("raw_source_id") or node.properties.get("objectid")
                   or node.properties.get("objectsid"))
            name = normalize_fqdn(node.properties.get("name") or node.label) \
                if node.node_type == NodeType.COMPUTER else (node.properties.get("name") or node.label)
            if sid or name:
                self._register(node.id, sid, name, None)
                adopted += 1
        return adopted


def active_nodes(graph: AttackGraph) -> list[GraphNode]:
    """Nodes excluding any folded into a canonical node (defensive; _absorb removes them)."""
    return [n for n in graph.nodes.values() if not n.metadata.get("merged_into")]
