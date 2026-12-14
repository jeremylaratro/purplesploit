"""Owned -> target escalation search over the AD transition catalog (design S2).

Multi-source uniform-cost (Dijkstra) search from every ``controlled`` principal to every
``high_value``/``operator_target`` node, over the transitions from ``ad_transitions``.
Structural membership steps cost 0; each exploit step is counted once. Returns bounded,
cost-ranked escalation paths with per-step technique + automation, so the viz layer (S3)
can draw them and the playbook recommender (S4) can turn the fully-automatable ones into
runnable playbooks. Traversability is not proof of exploitation -- each step carries its
automation/confidence so manual-actionable and advisory steps are visible, not hidden.
"""
from __future__ import annotations

import heapq
from collections import defaultdict
from dataclasses import dataclass, field
from math import inf
from typing import Optional

from purplesploit.core.attack_graph import AttackGraph, NodeType
from .ad_transitions import (Transition, derive_transitions, STRUCTURAL, AUTOMATABLE,
                             COMPROMISE_EFFECTS, CATALOG_VERSION)
from .ad_classify import classify

_OWNED_TRUE = {True, 1, "1", "true", "True", "yes", "Yes"}


def _auto_start_ids(graph: AttackGraph, high_value_ids: set) -> set:
    """Auto-mode (`ad-auto`) start-set when no principal is named: every non-high-value USER/COMPUTER
    principal, PLUS any BloodHound ``owned``-marked principal (even a high-value one you already
    control). Owned marks never *narrow* the search -- a no-``--owned`` run is always "all
    principals", so a stray owned marker in the dump cannot silently hide the rest (cyber review)."""
    principals = [n for n in graph.nodes.values()
                  if not n.metadata.get("merged_into")
                  and n.node_type in (NodeType.USER, NodeType.COMPUTER)]
    owned = {n.id for n in principals if (n.properties or {}).get("owned") in _OWNED_TRUE}
    base = {n.id for n in principals if n.id not in high_value_ids}
    return base | owned


@dataclass
class EscalationPath:
    start_id: str
    target_id: str
    cost: float
    steps: list[Transition]
    graph: AttackGraph = field(repr=False, default=None)

    def _label(self, node_id: str) -> str:
        n = self.graph.nodes.get(node_id) if self.graph else None
        return (n.label if n else node_id)

    @property
    def fully_automatable(self) -> bool:
        return all(s.automation in (AUTOMATABLE, STRUCTURAL) for s in self.steps)

    def to_dict(self) -> dict:
        return {
            "start": self._label(self.start_id),
            "target": self._label(self.target_id),
            "target_id": self.target_id,
            "cost": round(self.cost, 2),
            "hops": len([s for s in self.steps if s.automation != STRUCTURAL]),
            "fully_automatable": self.fully_automatable,
            "terminal_effect": self.steps[-1].effect if self.steps else None,
            # a 'control' terminal means you can modify the target but have not compromised
            # it -- the path is a finding, not a full takeover (cyber review HIGH 2).
            "terminal_compromised": bool(self.steps) and self.steps[-1].effect in COMPROMISE_EFFECTS,
            "steps": [{**s.to_dict(), "source_label": self._label(s.source_id),
                       "target_label": self._label(s.target_id)} for s in self.steps],
        }


def find_escalations(graph: AttackGraph, *, controlled=(), operator_targets=(),
                     classification: Optional[dict] = None, auto_start: bool = False,
                     max_cost: float = 25.0, top_k: int = 100) -> dict:
    """Find cost-ranked escalation paths from controlled principals to high-value targets.

    ``classification`` may be supplied (already run) or is computed from ``controlled`` /
    ``operator_targets``. When ``auto_start`` is set and no principal is marked controlled, the
    search starts from the auto start-set (``_auto_start_ids``) so a raw dump yields every path to
    a high-value target. Returns {paths: [...], classification: {...}, catalog_version}.
    """
    if classification is None:
        classification = classify(graph, controlled=controlled, operator_targets=operator_targets)
    start_ids = set(classification["controlled"])
    high_value = set(classification["high_value"]) | set(classification["operator_target"])
    # Auto-mode only when NO principal was requested. Gating on `controlled` (the request), not on
    # the resolved start_ids, means a controlled selector that matches nothing (e.g. a typo) yields
    # an empty result rather than silently widening to every principal (cyber review).
    if auto_start and not controlled and not start_ids:
        start_ids = _auto_start_ids(graph, high_value)
    targets = high_value - start_ids

    adj: dict[str, list[Transition]] = defaultdict(list)
    for t in derive_transitions(graph):
        adj[t.source_id].append(t)

    # State-based UCS: state = (node_id, access). ``access`` is one of three levels, because
    # how you arrived decides which of the node's outbound edges you may actually use:
    #   KEY  -- you hold the principal's key / host (a start node, or an arrival via a
    #           COMPROMISE-class effect that is NOT a bare SID carry). Expand everything.
    #   AUTH -- you carry only the principal's SID/authorization (a ``member`` arrival:
    #           group membership, or SID history). You may use SID-gated edges (group
    #           membership, ACL rights the SID is granted, local-admin-by-SID), but NOT
    #           edges that need the target's own key or host -- constrained/RBCD delegation,
    #           a session on a host you have not compromised, an sMSA dump, or a second
    #           (non-transitive) SID-history hop. SID history puts the target's SID in your
    #           PAC; it does not hand you its key (cyber review HIGH 1).
    #   CTRL -- a 'control' arrival (WriteDacl/Owns/...). Marks the node reached but is a
    #           leaf -- never chains through an object you can only modify (review HIGH 2).
    # Three access levels per node also let control, authorization and key routes coexist
    # without a cheaper weaker route hiding a stronger one (MEDIUM 5).
    KEY, AUTH, CTRL = 2, 1, 0
    # Rights whose exploitation requires the arrived principal's own key or host, so a bare
    # SID carry (AUTH) cannot use them. Compared case-folded against Transition.right, because
    # a right can arrive as a canonical typed-edge name OR as a raw ACE RightName whose case
    # varies by collector (e.g. an ACE "allowedtoact" must gate the same as the typed edge).
    KEY_REQUIRING = {"allowedtodelegate", "allowedtoact", "hassession",
                     "dumpsmsapassword", "hassidhistory"}

    def _arrival(t) -> int:
        # ``member`` = SID/authorization carry only (no key); other compromise effects give
        # the key; anything else is a non-expanding control arrival.
        if t.effect == "member":
            return AUTH
        if t.effect in COMPROMISE_EFFECTS:
            return KEY
        return CTRL

    dist: dict[tuple, float] = {(s, KEY): 0.0 for s in start_ids}
    origin: dict[tuple, str] = {(s, KEY): s for s in start_ids}
    prev: dict[tuple, tuple[tuple, Transition]] = {}
    pq: list[tuple[float, tuple]] = [(0.0, (s, KEY)) for s in start_ids]
    heapq.heapify(pq)
    while pq:
        d, state = heapq.heappop(pq)
        if d > dist.get(state, inf) or d > max_cost:
            continue
        u, access = state
        if access == CTRL and u not in start_ids:
            continue                                   # control-only arrival: do not expand
        for t in adj.get(u, []):
            if access == AUTH and str(t.right).lower() in KEY_REQUIRING:
                continue                               # SID carry cannot use a key/host edge
            naccess = _arrival(t)
            nstate = (t.target_id, naccess)
            nd = d + t.cost
            if nd <= max_cost and nd < dist.get(nstate, inf):
                dist[nstate] = nd
                prev[nstate] = (state, t)
                origin[nstate] = origin.get(state, u)
                heapq.heappush(pq, (nd, nstate))

    def _best_state(tgt):
        # Prefer the strongest arrival (a real key takeover) even if a weaker route is
        # cheaper -- a cheaper 'control'/'auth' route must not hide a compromise (MED 5).
        for access in (KEY, AUTH, CTRL):
            if (tgt, access) in dist:
                return (tgt, access)
        return None

    paths: list[EscalationPath] = []
    for tgt in targets:
        if tgt in start_ids:
            continue
        state = _best_state(tgt)
        if state is None:
            continue
        steps, cur, guard = [], state, 0
        while cur in prev and guard < 10_000:
            p, t = prev[cur]
            steps.append(t)
            cur = p
            guard += 1
        steps.reverse()
        if steps:
            paths.append(EscalationPath(origin.get(state, state[0]), tgt, dist[state], steps, graph))

    paths.sort(key=lambda p: (p.cost, p.target_id))
    paths = paths[:top_k]
    return {
        "catalog_version": CATALOG_VERSION,
        "classification": classification["counts"],
        "path_count": len(paths),
        "paths": [p.to_dict() for p in paths],
    }
