"""Rank viable credential-producing hops using BloodHound AD relationships.

The graph is advisory: membership and selected user-takeover ACLs estimate
remaining *credential* hops to Domain Admin. Runtime probes and proof receipts
remain the authority for execution and success. Unknown graph data preserves
the caller's existing order; it never suppresses a candidate.
"""
from __future__ import annotations

from collections import deque

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType


# Each right can plausibly produce a user's credential through an already
# registered module. Other ACLs (group writes, GPOs, trusts, machine access)
# require distinct composition semantics and are not treated as identity hops.
_USER_TAKEOVER_RIGHTS = frozenset({
    "genericall", "genericwrite", "addkeycredentiallink", "forcechangepassword",
})
_CREDENTIAL_TARGET_PARAM = {
    "ADCS-ESC1": "impersonate",
    "ADCS-ESC2": "impersonate",
    "ADCS-ESC3": "impersonate",
    "ADCS-ESC4": "impersonate",
    "ADCS-ESC7-OFFICER": "impersonate",
    "GENERIC-ALL": "target",
    "SHADOW-CREDS": "account",
    "FORCE-CHANGE-PASSWORD": "victim",
    "TARGETED-KERBEROAST": "victim",
    "KERBEROAST": "principal",
    "ASREP": "principal",
}


def _account(value: str) -> str:
    value = str(value or "").strip().casefold()
    return value.rsplit("\\", 1)[-1].split("@", 1)[0]


class BloodHoundRanker:
    """Shortest supported user-takeover route from a candidate identity to DA."""

    def __init__(self, graph: AttackGraph, domain: str):
        self.graph = graph
        self.domain = (domain or "").casefold()
        self.users = {node.id: node for node in graph.nodes.values()
                      if node.node_type == NodeType.USER
                      and node.label.casefold().endswith("@" + self.domain)}
        self.by_account = {_account(node.label): node.id for node in self.users.values()}
        self.memberships: dict[str, set[str]] = {}
        self.takeovers: dict[str, set[str]] = {}
        for edge in graph.edges.values():
            if edge.edge_type == EdgeType.MEMBER_OF:
                self.memberships.setdefault(edge.source_id, set()).add(edge.target_id)
            if edge.edge_type != EdgeType.ACL_RIGHT or edge.target_id not in self.users:
                continue
            rights = {str(item.get("right", "")).casefold()
                      for item in edge.properties.get("acl_entries", [])
                      if isinstance(item, dict)}
            if rights & _USER_TAKEOVER_RIGHTS:
                self.takeovers.setdefault(edge.source_id, set()).add(edge.target_id)

    def _groups(self, node_id: str) -> set[str]:
        have = {node_id}
        pending = [node_id]
        while pending:
            for group in self.memberships.get(pending.pop(), ()):
                if group not in have:
                    have.add(group)
                    pending.append(group)
        return have

    def _is_da(self, node_id: str) -> bool:
        for member in self._groups(node_id):
            node = self.graph.nodes.get(member)
            if (node and node.node_type == NodeType.GROUP
                    and node.label.casefold() == "domain admins@" + self.domain):
                return True
        return False

    def distance(self, principal: str) -> int | None:
        """Minimum plausible user-takeover hops, or None when not represented."""
        start = self.by_account.get(_account(principal))
        if start is None:
            return None
        todo = deque([(start, 0)])
        seen = {start}
        while todo:
            current, distance = todo.popleft()
            if self._is_da(current):
                return distance
            for member in self._groups(current):
                for target in self.takeovers.get(member, ()):
                    if target not in seen:
                        seen.add(target)
                        todo.append((target, distance + 1))
        return None

    def rank(self, verdicts: list, params: dict | None = None) -> list:
        """Stable shortest-path ordering of eligible verdicts; no eligibility change."""
        params = params or {}

        def score(verdict):
            if not getattr(verdict, "eligible_for_autoexploit", False):
                return None
            technique = getattr(verdict, "technique", "")
            if technique == "DCSYNC":
                return 0
            selector = _CREDENTIAL_TARGET_PARAM.get(technique)
            if selector is None:
                return None
            bound = {**(params.get(technique) or {}),
                     **(getattr(verdict, "candidate_params", None) or {})}
            target = bound.get(selector)
            if not target and technique == "ADCS-ESC1":
                target = "Administrator"
            if not target:
                return None
            distance = self.distance(target)
            return 1 + distance if distance is not None else None

        scored = [(score(verdict), index, verdict) for index, verdict in enumerate(verdicts)]
        return [verdict for value, _, verdict in sorted(
            scored, key=lambda item: (item[0] is None,
                                      item[0] if item[0] is not None else 0,
                                      item[1]))]
