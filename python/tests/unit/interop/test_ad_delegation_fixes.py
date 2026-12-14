"""Correctness fixes for the delegation/SID-history increment.

Each test corresponds to a verified finding from the Mythos cyber-top cross-family review of
the delegation/SID-history ingestion diff (docs/reviews/AD-ENGINE-DELEG-REVIEW-14DEC2026.md).
These are the RED-provable gates for the v8.8.0 fix round: every assertion fails against the
pre-fix implementation (false automatable paths / dropped foreign SIDs) and passes after.
"""
import json

from purplesploit.core.attack_graph import EdgeType
from purplesploit.interop.bloodhound import import_bloodhound
from purplesploit.validation.ad_search import find_escalations
from purplesploit.validation.ad_transitions import ADVISORY, derive_transitions

DOM = "S-1-5-21-1-1-1"
FOREIGN = "S-1-5-21-9-9-9"       # an uncollected foreign domain


def _mk(path, users=(), computers=(), groups=()):
    path.mkdir(parents=True, exist_ok=True)
    (path / "u.json").write_text(json.dumps(
        {"meta": {"type": "users", "version": 5, "count": len(users)}, "data": list(users)}))
    (path / "c.json").write_text(json.dumps(
        {"meta": {"type": "computers", "version": 5, "count": len(computers)}, "data": list(computers)}))
    (path / "g.json").write_text(json.dumps(
        {"meta": {"type": "groups", "version": 5, "count": len(groups)}, "data": list(groups)}))
    return import_bloodhound(path)


def _rights(path):
    return [(s["right"], s["effect"]) for s in path["steps"]]


# ---- HIGH 1: a SID-history arrival carries authorization, not the target's key ----
def test_sid_history_arrival_cannot_use_targets_delegation(tmp_path):
    START, MID, DC = f"{DOM}-1200", f"{DOM}-1201", f"{DOM}-1500"
    graph = _mk(
        tmp_path / "h1",
        users=[
            {"ObjectIdentifier": START, "Properties": {"name": "START@CORP.LOCAL"},
             "HasSIDHistory": [{"ObjectIdentifier": MID, "ObjectType": "User"}]},
            {"ObjectIdentifier": MID,
             "Properties": {"name": "MID@CORP.LOCAL", "trustedtoauth": True},
             "AllowedToDelegate": [{"ObjectIdentifier": DC, "ObjectType": "Computer"}]},
        ],
        computers=[{"ObjectIdentifier": DC, "Properties": {"name": "DC01.CORP.LOCAL", "isdc": True}}],
    )
    # Positive control: owning MID directly, its own delegation reaches the DC.
    assert any(p["target"] == "DC01.CORP.LOCAL"
               for p in find_escalations(graph, controlled=[MID])["paths"])
    # Owning START only carries MID's SID (authorization), not MID's key, so the delegation
    # edge must not be chained and the DC is unreachable from START (review HIGH 1).
    assert not any(p["target"] == "DC01.CORP.LOCAL"
                   for p in find_escalations(graph, controlled=[START])["paths"])


def test_sid_history_is_not_transitive(tmp_path):
    A, B, DA = f"{DOM}-1210", f"{DOM}-1211", f"{DOM}-512"   # DA = Domain Admins (tier0)
    graph = _mk(
        tmp_path / "h1b",
        users=[
            {"ObjectIdentifier": A, "Properties": {"name": "A@CORP.LOCAL"},
             "HasSIDHistory": [{"ObjectIdentifier": B, "ObjectType": "User"}]},
            {"ObjectIdentifier": B, "Properties": {"name": "B@CORP.LOCAL"},
             "HasSIDHistory": [{"ObjectIdentifier": DA, "ObjectType": "Group"}]},
        ],
        groups=[{"ObjectIdentifier": DA, "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"}}],
    )
    # B reaches Domain Admins via its own SID history; A (which only carries B's SID) does not,
    # because a second SID-history hop is not transitive.
    assert any(p["target"] == "DOMAIN ADMINS@CORP.LOCAL"
               for p in find_escalations(graph, controlled=[B])["paths"])
    assert not any(p["target"] == "DOMAIN ADMINS@CORP.LOCAL"
                   for p in find_escalations(graph, controlled=[A])["paths"])


# ---- HIGH 3: foreign / unresolved SID-history principals must not be silently dropped ----
def test_foreign_unresolved_sid_history_becomes_classified_target(tmp_path):
    START, EA = f"{DOM}-1300", f"{FOREIGN}-519"   # Enterprise Admins in an uncollected domain
    graph = _mk(
        tmp_path / "h3a",
        users=[{"ObjectIdentifier": START, "Properties": {"name": "START@CORP.LOCAL"},
                "HasSIDHistory": [{"ObjectIdentifier": EA, "ObjectType": "Base"}]}],  # type unresolved
    )
    res = find_escalations(graph, controlled=[START])
    assert res["classification"]["high_value"] == 1          # the -519 placeholder is flagged
    assert any(_rights(p) == [("HasSIDHistory", "member")] for p in res["paths"])


def test_properties_sidhistory_fallback_creates_edge(tmp_path):
    START, DA = f"{DOM}-1310", f"{FOREIGN}-512"
    # bloodhound-python records SID history only in Properties.sidhistory, with no HasSIDHistory array
    graph = _mk(
        tmp_path / "h3b",
        users=[{"ObjectIdentifier": START, "Properties": {"name": "START2@CORP.LOCAL", "sidhistory": [DA]}}],
    )
    assert len([e for e in graph.edges.values() if e.edge_type == EdgeType.HAS_SID_HISTORY]) == 1
    assert find_escalations(graph, controlled=[START])["classification"]["high_value"] == 1


# ---- MEDIUM 4: cross-domain SID history is inferred, same-domain is observed ----
def test_cross_domain_sid_history_confidence(tmp_path):
    START, CROSS, SAME = f"{DOM}-1320", f"{FOREIGN}-1400", f"{DOM}-1401"
    graph = _mk(
        tmp_path / "m4",
        users=[{"ObjectIdentifier": START, "Properties": {"name": "S@CORP.LOCAL"},
                "HasSIDHistory": [{"ObjectIdentifier": CROSS, "ObjectType": "User"},
                                  {"ObjectIdentifier": SAME, "ObjectType": "User"}]}],
    )
    conf = {graph.nodes[t.target_id].metadata["raw_source_id"]: t.confidence
            for t in derive_transitions(graph) if t.right == "HasSIDHistory"}
    assert conf[CROSS] == "inferred"
    assert conf[SAME] == "observed"


# ---- MEDIUM 5: a delegation edge must not point at a group/domain node ----
def test_delegation_to_group_is_dropped(tmp_path):
    COMP, DA = f"{DOM}-1500", f"{DOM}-512"
    graph = _mk(
        tmp_path / "m5",
        computers=[{"ObjectIdentifier": COMP,
                    "Properties": {"name": "SRV.CORP.LOCAL", "trustedtoauth": True},
                    "AllowedToDelegate": [{"ObjectIdentifier": DA, "ObjectType": "Group"}]}],
        groups=[{"ObjectIdentifier": DA, "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"}}],
    )
    # without the endpoint-type constraint this reads as a 1-hop automatable compromise of DA.
    assert not any(e.edge_type == EdgeType.ALLOWED_TO_DELEGATE for e in graph.edges.values())
    assert not any(p["target"] == "DOMAIN ADMINS@CORP.LOCAL"
                   for p in find_escalations(graph, controlled=[COMP])["paths"])


# ---- MEDIUM 6: an ACE whose RightName is AllowedToAct is advisory, never automatable ----
def test_ace_allowedtoact_is_not_automatable(tmp_path):
    PRIN, COMP = f"{DOM}-1600", f"{DOM}-1601"
    graph = _mk(
        tmp_path / "m6",
        users=[{"ObjectIdentifier": PRIN, "Properties": {"name": "P@CORP.LOCAL"}}],
        computers=[{"ObjectIdentifier": COMP, "Properties": {"name": "T.CORP.LOCAL"},
                    "Aces": [{"PrincipalSID": PRIN, "PrincipalType": "User",
                              "RightName": "AllowedToAct", "IsInherited": False}]}],
    )
    acl = [t for t in derive_transitions(graph) if str(t.right).lower() == "allowedtoact"]
    assert acl and all(t.automation == ADVISORY for t in acl)


# ---- Codex fix-review (round 2) regressions ----

def test_lowercase_ace_key_edge_still_gated_from_sid_history(tmp_path):
    # An ACE RightName keeps its raw case; the key-edge gate must match case-insensitively,
    # or a lowercase "allowedtoact" re-opens the HIGH-1 class (SID-history -> AUTH -> key edge).
    START, MID, DC = f"{DOM}-1900", f"{DOM}-1901", f"{DOM}-1902"
    graph = _mk(
        tmp_path / "c1",
        users=[
            {"ObjectIdentifier": START, "Properties": {"name": "ST@CORP.LOCAL"},
             "HasSIDHistory": [{"ObjectIdentifier": MID, "ObjectType": "User"}]},
            {"ObjectIdentifier": MID, "Properties": {"name": "MD@CORP.LOCAL"}},
        ],
        computers=[{"ObjectIdentifier": DC, "Properties": {"name": "DC9.CORP.LOCAL", "isdc": True},
                    "Aces": [{"PrincipalSID": MID, "PrincipalType": "User",
                              "RightName": "allowedtoact", "IsInherited": False}]}],
    )
    # MID directly can traverse its own allowedtoact edge to the DC.
    assert any(p["target"] == "DC9.CORP.LOCAL"
               for p in find_escalations(graph, controlled=[MID])["paths"])
    # START only carries MID's SID -> the key edge must stay blocked despite the lowercase right.
    assert not any(p["target"] == "DC9.CORP.LOCAL"
                   for p in find_escalations(graph, controlled=[START])["paths"])


def test_junk_sid_history_identifier_is_not_tier0(tmp_path):
    START = f"{DOM}-1910"
    graph = _mk(
        tmp_path / "c2",
        # "S-1-5-NOT-A-SID-512" is prefix-shaped like a SID but is not one; it must not be
        # minted as a placeholder nor classified tier-0 by its "-512" suffix.
        users=[{"ObjectIdentifier": START, "Properties": {"name": "ST2@CORP.LOCAL"},
                "HasSIDHistory": [{"ObjectIdentifier": "S-1-5-NOT-A-SID-512", "ObjectType": "Base"},
                                  {"ObjectIdentifier": "NOT-A-SID-512", "ObjectType": "Base"}]}],
    )
    res = find_escalations(graph, controlled=[START])
    assert res["classification"]["high_value"] == 0   # junk identifier must not mint a tier-0 node
    assert res["paths"] == []


def test_delegation_group_declared_rejected_despite_prior_user_placeholder(tmp_path):
    # An earlier reference can place SID X in the index as a USER; a later AllowedToDelegate that
    # declares X as a Group must still be rejected (the declared type is authoritative), so the
    # placeholder type cannot launder a group endpoint into a false -512 compromise (review #3).
    USER, COMP = f"{DOM}-2001", f"{DOM}-2000"
    X = f"{FOREIGN}-512"
    graph = _mk(
        tmp_path / "c5",
        users=[{"ObjectIdentifier": USER, "Properties": {"name": "U@CORP.LOCAL"},
                "HasSIDHistory": [{"ObjectIdentifier": X, "ObjectType": "User"}]}],  # X -> USER placeholder
        computers=[{"ObjectIdentifier": COMP,
                    "Properties": {"name": "SRV3.CORP.LOCAL", "trustedtoauth": True},
                    "AllowedToDelegate": [{"ObjectIdentifier": X, "ObjectType": "Group"}]}],
    )
    assert not any(e.edge_type == EdgeType.ALLOWED_TO_DELEGATE for e in graph.edges.values())
    assert not any(any(s["right"] == "AllowedToDelegate" for s in p["steps"])
                   for p in find_escalations(graph, controlled=[COMP])["paths"])


def test_delegation_to_uncollected_group_creates_no_placeholder(tmp_path):
    COMP, GRP = f"{DOM}-1920", f"{FOREIGN}-512"   # uncollected foreign group SID
    graph = _mk(
        tmp_path / "c3",
        computers=[{"ObjectIdentifier": COMP,
                    "Properties": {"name": "SRV2.CORP.LOCAL", "trustedtoauth": True},
                    "AllowedToDelegate": [{"ObjectIdentifier": GRP, "ObjectType": "Group"}]}],
    )
    # the group endpoint is rejected before a placeholder is minted, so it cannot pollute
    # high_value classification (review MED 3).
    assert not any(e.edge_type == EdgeType.ALLOWED_TO_DELEGATE for e in graph.edges.values())
    assert find_escalations(graph, controlled=[COMP])["classification"]["high_value"] == 0


def test_trustedtoauth_uppercase_string_enables_pt(tmp_path):
    DLG, TGT = f"{DOM}-1930", f"{DOM}-1931"
    graph = _mk(
        tmp_path / "c4",
        users=[{"ObjectIdentifier": DLG,
                "Properties": {"name": "D@CORP.LOCAL", "trustedtoauth": "TRUE"},
                "AllowedToDelegate": [{"ObjectIdentifier": TGT, "ObjectType": "Computer"}]}],
        computers=[{"ObjectIdentifier": TGT, "Properties": {"name": "T2.CORP.LOCAL"}}],
    )
    tx = [t for t in derive_transitions(graph) if t.right == "AllowedToDelegate"]
    assert tx and all(t.technique == "CONSTRAINED-DELEG-PT" for t in tx)
