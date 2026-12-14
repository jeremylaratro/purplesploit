"""Versioned AD transition catalog (design S2; the fact -> derived-transition model).

A transition converts a graph relationship + node facts into a traversable escalation
step with an explicit effect, automation status, confidence and cost. Structural edges
(group membership, contains) propagate privilege at zero exploit cost; actionable edges
map to a registered technique where one exists (``automatable``), surface as a valid but
un-automated step otherwise (``manual_actionable``), and never claim more than the right
grants. Correctness follows the cyber review: ``Owns`` -> WRITE-DACL (not WRITE-OWNER),
``GenericWrite`` is expanded by target class (not GenericAll), ``AllExtendedRights`` by
class, and ``GetChanges`` ∧ ``GetChangesAll`` is the derived DCSync conjunction.

Traversal is forward over the existing edges: controlling ``source`` lets you reach/
compromise ``target`` by the named transition.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.validation.executors import is_implemented

CATALOG_VERSION = "ad-transitions-1"

# automation levels
AUTOMATABLE = "automatable"            # a registered technique + edge present
MANUAL = "manual_actionable"           # a valid step with no registered module
STRUCTURAL = "structural"             # entitlement propagation; no action, zero cost
ADVISORY = "advisory"                  # relationship shown, exploitability not asserted

# Effects that COMPROMISE the target (you can then use its outbound privileges). A
# "control" effect means you can modify the object but have NOT compromised it, so the
# search must not chain through it (cyber review S2-S5 HIGH 2).
COMPROMISE_EFFECTS = frozenset({"compromise", "credential", "member", "dcsync", "host_admin"})

# Read-only / non-escalating rights: never emitted as a transition.
_NON_ESCALATING = frozenset({"readproperty", "genericread", "readcontrol",
                             "listchildren", "listobject", "readaccount", "getchangesinfilteredset"})


@dataclass
class Transition:
    source_id: str
    target_id: str
    effect: str                        # control | compromise | credential | member | dcsync | host_admin
    right: Optional[str] = None        # the enabling right / edge name
    technique: Optional[str] = None    # registered technique id, if any
    automation: str = MANUAL
    confidence: str = "observed"
    cost: float = 1.0
    notes: str = ""

    def to_dict(self) -> dict:
        return {"source": self.source_id, "target": self.target_id, "effect": self.effect,
                "right": self.right, "technique": self.technique, "automation": self.automation,
                "confidence": self.confidence, "cost": self.cost, "notes": self.notes}


def _auto(technique: Optional[str]) -> str:
    return AUTOMATABLE if (technique and is_implemented(technique)) else MANUAL


# right (lowercased BloodHound RightName) -> list of (technique, effect) by target type.
# A right that only yields *control* (WriteDacl/WriteOwner/Owns) produces a control effect;
# the follow-on second operation is a separate transition the search can take next.
def _acl_transitions(right: str, target_type: NodeType) -> list[tuple[Optional[str], str]]:
    r = right.lower()
    if r in _NON_ESCALATING:
        return []                              # read-only right -> not a transition
    if r in ("genericall",):                   # full control -> direct takeover (reset/shadow)
        return [("GENERIC-ALL", "compromise")]
    if r in ("writedacl",):                     # modify DACL only -> control, needs a follow-on
        return [("WRITE-DACL", "control")]
    if r in ("writeowner", "owns"):            # owner/WriteOwner -> can write the DACL
        return [("WRITE-DACL", "control")]
    if r in ("forcechangepassword",):
        return [("FORCE-CHANGE-PASSWORD", "compromise")]
    if r in ("addkeycredentiallink",):
        return [("SHADOW-CREDS", "compromise")]
    if r in ("writespn",):
        return [("TARGETED-KERBEROAST", "credential")]
    if r in ("addmember", "addself"):
        return [("ADD-MEMBER", "member")]
    if r in ("allowedtoact",):                 # RBCD already configured -> S4U (manual: the
        return [(None, "compromise")]          # RBCD executor CONFIGURES rbcd; cf. typed branch
    if r in ("addallowedtoact", "writeaccountrestrictions"):
        return [("RBCD", "control")]           # configure-RBCD (needs a controlled SPN acct)
    if r in ("readlapspassword", "synclapspassword"):
        return [("LAPS", "credential")]
    if r in ("readgmsapassword",):
        return [("GMSA-READ", "credential")]
    if r in ("genericwrite",):                 # expand by target class (NOT full control)
        if target_type == NodeType.GROUP:
            return [("ADD-MEMBER", "member")]
        if target_type == NodeType.COMPUTER:
            return [("SHADOW-CREDS", "compromise"), ("RBCD", "control")]
        if target_type == NodeType.USER:
            return [("TARGETED-KERBEROAST", "credential"), ("SHADOW-CREDS", "compromise")]
        return [(None, "control")]             # DOMAIN/other: no generic user techniques
    if r in ("allextendedrights",):
        if target_type == NodeType.USER:
            return [("FORCE-CHANGE-PASSWORD", "compromise")]
        if target_type == NodeType.DOMAIN:
            return [("DCSYNC", "dcsync")]
        return [(None, "control")]             # computer/group/other: advisory control
    if r in ("gpo-abuse", "writegplink"):
        return [("GPO-ABUSE", "control")]
    return [(None, "control")]                 # unknown right -> advisory control (never automatable)


_DCSYNC_RIGHTS = {"getchanges", "getchangesall", "ds-replication-get-changes",
                  "ds-replication-get-changes-all"}

def _is_true(v) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v == 1
    if isinstance(v, str):
        return v.strip().casefold() in {"true", "1", "yes"}
    return False


def _truthy_prop(node, key: str) -> bool:
    """A BloodHound boolean property (e.g. ``trustedtoauth``) read case-insensitively for both
    the key and the value, so ``True`` / ``"true"`` / ``"TRUE"`` / ``"yes"`` / ``1`` all count."""
    props = getattr(node, "properties", None) or {}
    lk = key.casefold()
    for k, v in props.items():
        if str(k).casefold() == lk:
            return _is_true(v)
    return False


def _domain_sid(node) -> Optional[str]:
    """The domain portion of the node's first S-1-5-21 SID (RID stripped), or None.

    Reads the same SID surface as ad_classify (primary + objectid/objectsid + alias SIDs)
    so the cross-domain test holds for ldapdomaindump/bloodyAD nodes too."""
    meta = getattr(node, "metadata", None) or {}
    props = getattr(node, "properties", None) or {}
    candidates = [meta.get("raw_source_id"), props.get("objectid"), props.get("objectsid")]
    candidates.extend(meta.get("aliases", {}).get("sids", []))
    for sid in candidates:
        s = str(sid) if sid else ""
        parts = s.split("-")
        # a full object SID is S-1-5-21-<a>-<b>-<c>-<rid> (8 parts); the domain is the first 7
        if s.startswith("S-1-5-21-") and len(parts) >= 8:
            return "-".join(parts[:7])
    return None


def derive_transitions(graph: AttackGraph) -> list[Transition]:
    """Walk the AD graph and emit the traversable transition set."""
    out: list[Transition] = []
    repl: dict[tuple[str, str], set[str]] = {}   # (principal, domain) -> replication rights

    for edge in graph.edges.values():
        src, tgt = edge.source_id, edge.target_id
        tnode = graph.nodes.get(tgt)
        snode = graph.nodes.get(src)
        if tnode is None or snode is None:
            continue
        et = edge.edge_type
        if et == EdgeType.MEMBER_OF:
            out.append(Transition(src, tgt, "member", right="MemberOf",
                                  automation=STRUCTURAL, cost=0.0,
                                  notes="group privilege propagation"))
        elif et == EdgeType.ADMIN_TO:
            out.append(Transition(src, tgt, "host_admin", right="AdminTo",
                                  technique=None, automation=MANUAL, cost=1.0,
                                  notes="local admin -> host compromise + credential collection"))
        elif et == EdgeType.HAS_SESSION:
            # computer -> user: a controlled computer exposes the session user's creds
            out.append(Transition(src, tgt, "credential", right="HasSession",
                                  technique="LSA-DUMP" if is_implemented("LSA-DUMP") else None,
                                  automation=_auto("LSA-DUMP"), confidence="inferred", cost=3.0,
                                  notes="stale credential exposure; requires host compromise first"))
        elif et == EdgeType.ALLOWED_TO_DELEGATE:
            # Protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION on the source) is what makes
            # constrained delegation a push-button any-user compromise: S4U2self yields a
            # forwardable ticket for an arbitrary user, then S4U2proxy to the target SPN.
            # Without it, only a victim who Kerberos-authenticates to the source can be
            # relayed -- still a compromise, but not automatable. This matches the engine's
            # own probe, which refuses the PT recipe when the UAC flag is absent (HIGH 2).
            if _truthy_prop(snode, "trustedtoauth"):
                out.append(Transition(
                    src, tgt, "compromise", right="AllowedToDelegate",
                    technique="CONSTRAINED-DELEG-PT", automation=_auto("CONSTRAINED-DELEG-PT"),
                    cost=2.0,
                    notes="constrained delegation WITH protocol transition -> any-user S4U to target SPN",
                ))
            else:
                out.append(Transition(
                    src, tgt, "compromise", right="AllowedToDelegate", technique=None,
                    automation=MANUAL, confidence="inferred", cost=2.0,
                    notes=("constrained delegation without protocol transition; requires a "
                           "Kerberos-authenticated victim to the source -> manual"),
                ))
        elif et == EdgeType.ALLOWED_TO_ACT:
            out.append(Transition(
                src, tgt, "compromise", right="AllowedToAct", technique=None,
                automation=MANUAL, cost=2.0,
                notes=("RBCD already configured -> S4U; a source without its own SPN needs the "
                       "U2U variant (overwrites that account's key); the registered RBCD "
                       "executor CONFIGURES rbcd, so treat as manual"),
            ))
        elif et == EdgeType.HAS_SID_HISTORY:
            # SID history puts the target's SID in the holder's PAC -- authorization only, no
            # key (the search restricts what that can chain into; HIGH 1). Across a domain or
            # forest boundary SID filtering can strip it (RIDs < 1000 are always filtered), so
            # a cross-domain carry is inferred, not observed (MEDIUM 4).
            sdom, tdom = _domain_sid(snode), _domain_sid(tnode)
            cross = bool(sdom and tdom and sdom != tdom)
            out.append(Transition(
                src, tgt, "member", right="HasSIDHistory", automation=STRUCTURAL, cost=0.0,
                confidence="inferred" if cross else "observed",
                notes=("cross-domain SID history -> subject to SID filtering across the trust"
                       if cross else "SID history carries the target's privileges"),
            ))
        elif et == EdgeType.DUMP_SMSA_PASSWORD:
            out.append(Transition(
                src, tgt, "credential", right="DumpSMSAPassword", technique=None,
                automation=MANUAL, confidence="inferred", cost=2.0,
            ))
        elif et == EdgeType.ACL_RIGHT:
            for entry in (edge.properties.get("acl_entries") or []):
                right = str(entry.get("right", "")).strip()
                if not right:
                    continue
                rl = right.lower()
                if rl in _DCSYNC_RIGHTS and tnode.node_type == NodeType.DOMAIN:
                    repl.setdefault((src, tgt), set()).add(rl)
                    continue
                for technique, effect in _acl_transitions(right, tnode.node_type):
                    out.append(Transition(src, tgt, effect, right=right, technique=technique,
                                          automation=_auto(technique) if technique else ADVISORY,
                                          cost=2.0 if effect == "control" else 1.0))
        elif et == EdgeType.TRUSTED_BY:
            # trust traversal is conditional (SID filtering, direction, type) -> advisory
            out.append(Transition(src, tgt, "control", right="TrustedBy",
                                  automation=ADVISORY, confidence="inferred", cost=5.0,
                                  notes="trust relationship; abuse is conditional, verify manually"))

    # derived DCSync conjunction: both replication rights on the same domain
    for (principal, domain), rights in repl.items():
        has_changes = any(r in rights for r in ("getchanges", "ds-replication-get-changes"))
        has_all = any(r in rights for r in ("getchangesall", "ds-replication-get-changes-all"))
        if has_changes and has_all:
            out.append(Transition(principal, domain, "dcsync", right="GetChanges+GetChangesAll",
                                  technique="DCSYNC", automation=_auto("DCSYNC"), cost=1.0,
                                  notes="derived: both replication rights present"))
        else:
            out.append(Transition(principal, domain, "control",
                                  right="GetChanges" if has_changes else "GetChangesAll",
                                  technique=None, automation=ADVISORY, confidence="inferred",
                                  cost=4.0, notes="partial replication right; DCSync needs both"))
    return out
