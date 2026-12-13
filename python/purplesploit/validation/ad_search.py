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

from purplesploit.core.attack_graph import AttackGraph
from .ad_transitions import (Transition, derive_transitions, STRUCTURAL, AUTOMATABLE,
                             COMPROMISE_EFFECTS, CATALOG_VERSION)
from .ad_classify import classify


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
                     classification: Optional[dict] = None,
                     max_cost: float = 25.0, top_k: int = 100) -> dict:
    """Find cost-ranked escalation paths from controlled principals to high-value targets.

    ``classification`` may be supplied (already run) or is computed from ``controlled`` /
    ``operator_targets``. Returns {paths: [...], classification: {...}, catalog_version}.
    """
    if classification is None:
        classification = classify(graph, controlled=controlled, operator_targets=operator_targets)
    start_ids = set(classification["controlled"])
    targets = (set(classification["high_value"]) | set(classification["operator_target"])) - start_ids

    adj: dict[str, list[Transition]] = defaultdict(list)
    for t in derive_transitions(graph):
        adj[t.source_id].append(t)

    # State-based UCS: state = (node_id, compromised). Outbound privileges are expanded
    # ONLY from a start or a state reached via a COMPROMISE-class effect -- a "control"
    # arrival (WriteDacl/Owns/...) marks the node reached but is a leaf, so the search
    # never falsely chains through an object you can only modify (HIGH 2). The two states
    # per node also let a control route and a compromise route coexist (MEDIUM 5).
    Start = tuple  # (node_id, bool)
    dist: dict[tuple, float] = {(s, True): 0.0 for s in start_ids}
    origin: dict[tuple, str] = {(s, True): s for s in start_ids}
    prev: dict[tuple, tuple[tuple, Transition]] = {}
    pq: list[tuple[float, tuple]] = [(0.0, (s, True)) for s in start_ids]
    heapq.heapify(pq)
    while pq:
        d, state = heapq.heappop(pq)
        if d > dist.get(state, inf) or d > max_cost:
            continue
        u, comp = state
        if not (comp or u in start_ids):
            continue                                   # control-only arrival: do not expand
        for t in adj.get(u, []):
            ncomp = (t.effect in COMPROMISE_EFFECTS) or (t.automation == STRUCTURAL)
            nstate = (t.target_id, ncomp)
            nd = d + t.cost
            if nd <= max_cost and nd < dist.get(nstate, inf):
                dist[nstate] = nd
                prev[nstate] = (state, t)
                origin[nstate] = origin.get(state, u)
                heapq.heappush(pq, (nd, nstate))

    def _best_state(tgt):
        # Prefer a COMPROMISE arrival (a real takeover) even if a control-only route is
        # cheaper -- a cheaper 'control' route must not hide the compromise (review MED 5).
        if (tgt, True) in dist:
            return (tgt, True)
        if (tgt, False) in dist:
            return (tgt, False)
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
