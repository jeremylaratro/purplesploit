"""Turn fresh BloodHound user ACLs into bound, probe-checked autopwn hops."""
from __future__ import annotations

from purplesploit.core.attack_graph import EdgeType, NodeType

from . import discovery, probes
from .bloodhound_rank import BloodHoundRanker, _account
from .executors import get_executor
from .findings import NormalizedFinding


_RIGHT_CANDIDATES = (
    ({"genericall", "genericwrite"}, "GENERIC-ALL", "target"),
    ({"addkeycredentiallink"}, "SHADOW-CREDS", "account"),
    ({"forcechangepassword"}, "FORCE-CHANGE-PASSWORD", "victim"),
)


def project_da_verdicts(ctx, graph, cfg, fence, params, admission):
    """Use a fresh graph's DA membership as a DCSYNC precondition candidate.

    The graph confirms only membership; the DCSYNC executor still must produce
    its replication receipt to establish the goal. Bound the DC to the same
    fence as every other hop.
    """
    admission.check()
    ranker = BloodHoundRanker(graph, cfg.domain)
    actor = ranker.by_account.get(_account(cfg.username))
    if actor is None or not ranker._is_da(actor):
        return []
    operator = params.get("DCSYNC") or {}
    if not isinstance(operator, dict):
        return []
    host = operator.get("dc_host") or cfg.dc_ip
    if not fence.contains(host):
        return []
    executor = get_executor("DCSYNC")
    if executor is None:
        return []
    finding = NormalizedFinding(
        source={}, finding_id="bloodhound-da-dcsync", host=host,
        technique="DCSYNC", technique_class=executor.technique_class, entity={})
    bound = {"dc_host": host}
    verdict = discovery._make_verdict(
        ctx, finding, True, False, "bloodhound_da_membership",
        {"domain_admins_membership": True}, True, {**operator, **bound})
    verdict.candidate_params = bound
    return [verdict] if verdict.eligible_for_autoexploit else []


def project_acl_verdicts(ctx, graph, cfg, params, admission, limit=16):
    """Probe direct user-takeover ACLs held by this identity.

    A collector ACE is a candidate, never an execution receipt. The target is
    carried into the executor; explicit runtime probes still determine auto
    eligibility. The bound target wins over any global selector override so a
    probe for one object cannot accidentally authorize execution on another.
    """
    ranker = BloodHoundRanker(graph, cfg.domain)
    actor = ranker.by_account.get(_account(cfg.username))
    if actor is None:
        return []
    rows = []
    seen = set()
    for edge in graph.edges.values():
        if edge.edge_type != EdgeType.ACL_RIGHT or edge.source_id != actor:
            continue
        target = ranker.users.get(edge.target_id)
        if target is None or target.node_type != NodeType.USER or target.id == actor:
            continue
        account = target.label.split("@", 1)[0]
        rights = {str(entry.get("right", "")).casefold()
                  for entry in edge.properties.get("acl_entries", ())
                  if isinstance(entry, dict)}
        for supported, technique, selector in _RIGHT_CANDIDATES:
            if not (rights & supported) or (technique, account.casefold()) in seen:
                continue
            seen.add((technique, account.casefold()))
            distance = ranker.distance(account)
            rows.append((distance is None, distance or 0, technique, account, selector))
    rows.sort()
    out = []
    probe_ctx = discovery._probe_ctx(ctx, 30)
    for _, _, technique, account, selector in rows[:limit]:
        admission.check()
        executor = get_executor(technique)
        if executor is None:
            continue
        entity = {"target": account} if technique == "GENERIC-ALL" else (
                 {"principal": account} if technique == "FORCE-CHANGE-PASSWORD" else {})
        bound = {selector: account}
        overrides = {**(params.get(technique) or {}), **bound}
        finding = NormalizedFinding(source={}, finding_id="bloodhound-acl-" + technique,
                                    host=cfg.dc_ip, technique=technique,
                                    technique_class=executor.technique_class, entity=entity)
        result = probes.probe_finding(probe_ctx, finding)
        admission.check()
        viable = result.viable if result is not None else False
        unknown = result.unknown if result is not None else True
        # The fresh graph establishes the ACL side of SHADOW-CREDS. Its probe
        # independently establishes PKINIT; both must be positive to execute.
        if (technique == "SHADOW-CREDS" and viable and result is not None
                and result.evidence.get("pkinit_available") is True):
            unknown = False
        verdict = discovery._make_verdict(
            ctx, finding, viable, unknown,
            result.reason if result is not None else "no probe registered",
            result.evidence if result is not None else {}, True, overrides)
        # Password resets cannot satisfy the driver's verified-rollback rule.
        # Keep the candidate visible but out of autonomous execution.
        if technique == "FORCE-CHANGE-PASSWORD":
            verdict.eligible_for_autoexploit = False
        verdict.candidate_params = bound
        verdict.entity = entity
        out.append(verdict)
    return out
