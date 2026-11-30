"""Turn fresh BloodHound user ACLs into bound, probe-checked autopwn hops."""
from __future__ import annotations

import re

from purplesploit.core.attack_graph import EdgeType, NodeType

from . import discovery, probes
from .bloodhound_rank import BloodHoundRanker, _account
from .executors import get_executor
from .findings import NormalizedFinding


_RIGHT_CANDIDATES = (
    ({"writedacl"}, "WRITE-DACL", "target"),
    ({"genericall", "genericwrite"}, "GENERIC-ALL", "target"),
    ({"genericall", "genericwrite"}, "TARGETED-KERBEROAST", "victim"),
    ({"addkeycredentiallink", "genericall"}, "SHADOW-CREDS", "account"),
    ({"forcechangepassword"}, "FORCE-CHANGE-PASSWORD", "victim"),
)
_GROUP_MEMBERSHIP_RIGHTS = frozenset({"genericall", "genericwrite"})
_GROUP_CANDIDATES = (
    ({"writedacl"}, "WRITE-DACL", "target"),
    (_GROUP_MEMBERSHIP_RIGHTS, "ADD-MEMBER", "group"),
)
_GPO_DN = re.compile(
    r"^CN=\{([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\},CN=POLICIES,CN=SYSTEM,", re.I)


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
    rows = _acl_rows(graph, cfg)
    out = []
    probe_ctx = discovery._probe_ctx(ctx, 30)
    for _, _, technique, account, selector in rows[:limit]:
        admission.check()
        executor = get_executor(technique)
        if executor is None:
            continue
        if technique in {"GENERIC-ALL", "WRITE-DACL"}:
            entity = {"target": account}
        elif technique in {"FORCE-CHANGE-PASSWORD", "TARGETED-KERBEROAST"}:
            entity = {"principal": account}
        elif technique == "ADD-MEMBER":
            entity = {"group": account}
        elif technique == "SHADOW-CREDS":
            entity = {"account": account}
        else:
            entity = {}
        bound = {selector: account}
        overrides = {**(params.get(technique) or {}), **bound}
        finding = NormalizedFinding(source={}, finding_id="bloodhound-acl-" + technique,
                                    host=cfg.dc_ip, technique=technique,
                                    technique_class=executor.technique_class, entity=entity)
        result = probes.probe_finding(probe_ctx, finding)
        admission.check()
        viable = result.viable if result is not None else False
        unknown = result.unknown if result is not None else True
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


def _acl_rows(graph, cfg):
    """Stable graph-derived user and group targets for reviewed scans."""
    ranker = BloodHoundRanker(graph, cfg.domain)
    actor = ranker.by_account.get(_account(cfg.username))
    if actor is None:
        return []
    rows = []
    seen = set()
    for edge in graph.edges.values():
        if edge.edge_type != EdgeType.ACL_RIGHT or edge.source_id != actor:
            continue
        target = graph.nodes.get(edge.target_id)
        if (target is None or target.id == actor
                or target.node_type not in {NodeType.USER, NodeType.GROUP}
                or not target.label.casefold().endswith("@" + cfg.domain.casefold())):
            continue
        account = target.label.split("@", 1)[0]
        rights = {str(entry.get("right", "")).casefold()
                  for entry in edge.properties.get("acl_entries", ())
                  if isinstance(entry, dict)}
        candidates = (_RIGHT_CANDIDATES if target.node_type == NodeType.USER else
                      _GROUP_CANDIDATES)
        for supported, technique, selector in candidates:
            if not (rights & supported) or (technique, account.casefold()) in seen:
                continue
            seen.add((technique, account.casefold()))
            distance = (ranker.distance(account) if target.node_type == NodeType.USER
                        else None)
            rows.append((distance is None, distance or 0, technique, account, selector))
    rows.sort()
    return rows


def acl_candidate_findings(graph, cfg, hosts, params=None):
    """Bind all direct user ACL targets on the explicitly scoped DC."""
    scope = {host.rstrip(".").casefold() for host in hosts if host}
    if cfg.dc_ip.rstrip(".").casefold() not in scope:
        return []
    params = params or {}
    findings = []
    for index, (_, _, technique, account, selector) in enumerate(_acl_rows(graph, cfg)):
        if technique in params:
            continue
        executor = get_executor(technique)
        if executor is None:
            continue
        findings.append(NormalizedFinding(
            source={}, finding_id=f"bloodhound-acl-{technique}-{index}",
            host=cfg.dc_ip, technique=technique,
            technique_class=executor.technique_class,
            entity={**{selector: account}, **(
                {"principal": account} if technique == "TARGETED-KERBEROAST" else {})},
            _overrides={selector: account}))
    return findings


def gpo_candidate_findings(graph, cfg, hosts, params=None):
    """Bind a direct policy-write ACE to a GPO, with an in-scope client selector.

    BloodHound's ACL edge identifies the policy, but does not prove which
    client will execute it.  A reviewed proposal therefore requires the
    operator to select a scoped linked host; the executor checks it live.
    """
    scope = {host.rstrip(".").casefold() for host in hosts if host}
    if cfg.dc_ip.rstrip(".").casefold() not in scope:
        return []
    bound = (params or {}).get("GPO-ABUSE") or {}
    linked_host = bound.get("linked_host", "")
    if linked_host and linked_host.rstrip(".").casefold() not in scope:
        return []
    ranker = BloodHoundRanker(graph, cfg.domain)
    actor = ranker.by_account.get(_account(cfg.username))
    if actor is None:
        return []
    executor = get_executor("GPO-ABUSE")
    if executor is None:
        return []
    findings = []
    seen = set()
    for edge in graph.edges.values():
        if edge.edge_type != EdgeType.ACL_RIGHT or edge.source_id != actor:
            continue
        target = graph.nodes.get(edge.target_id)
        if target is None or target.node_type != NodeType.POLICY:
            continue
        rights = {str(entry.get("right", "")).casefold()
                  for entry in edge.properties.get("acl_entries", ())
                  if isinstance(entry, dict)}
        if not rights & {"genericall", "genericwrite"}:
            continue
        if str(target.properties.get("domain", "")).casefold() != cfg.domain.casefold():
            continue
        # BloodHound's ObjectIdentifier is the AD object's own objectGUID,
        # which differs from the policy GUID in its CN and SYSVOL path.
        match = _GPO_DN.match(str(target.properties.get("distinguishedname", "")))
        if match is None:
            continue
        guid = match.group(1).lower()
        if (bound.get("gpo_guid") and
                bound["gpo_guid"].strip("{}").casefold() != guid):
            continue
        if guid in seen:
            continue
        seen.add(guid)
        selectors = {"gpo_guid": guid}
        if linked_host:
            selectors["linked_host"] = linked_host
        findings.append(NormalizedFinding(
            source={}, finding_id=f"bloodhound-gpo-{guid}", host=cfg.dc_ip,
            technique="GPO-ABUSE", technique_class=executor.technique_class,
            entity=dict(selectors), _overrides=selectors))
    return findings
