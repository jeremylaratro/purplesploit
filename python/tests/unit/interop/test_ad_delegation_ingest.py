"""BloodHound delegation and SID-history edge ingestion and escalation paths."""
import json

from purplesploit.core.attack_graph import EdgeType
from purplesploit.interop.bloodhound import import_bloodhound
from purplesploit.validation.ad_search import find_escalations
from purplesploit.validation.ad_transitions import (
    AUTOMATABLE, MANUAL, STRUCTURAL, derive_transitions,
)


DOM = "S-1-5-21-7-8-9"
ALICE = f"{DOM}-1105"
DELEGATE = f"{DOM}-1106"
SID_USER = f"{DOM}-1107"
APP = f"{DOM}-3101"
DB = f"{DOM}-3102"
SMSA = f"{DOM}-4101"
DA = f"{DOM}-512"


def _bh_dir(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    users = {"meta": {"type": "users", "version": 5, "count": 3}, "data": [
        {"ObjectIdentifier": ALICE, "Properties": {"name": "ALICE@CORP.LOCAL"}},
        {"ObjectIdentifier": DELEGATE,
         "Properties": {"name": "DELEGATE@CORP.LOCAL", "trustedtoauth": True},
         "AllowedToDelegate": [
             {"ObjectIdentifier": APP, "ObjectType": "Computer"},
             {"ObjectIdentifier": []}, 17,
         ]},
        {"ObjectIdentifier": SID_USER, "Properties": {"name": "SIDUSER@CORP.LOCAL"},
         "HasSIDHistory": [
             {"ObjectIdentifier": DA, "ObjectType": "Group"}, None,
         ]},
    ]}
    computers = {"meta": {"type": "computers", "version": 5, "count": 2}, "data": [
        {"ObjectIdentifier": APP, "Properties": {"name": "APP.CORP.LOCAL"},
         "AllowedToAct": [
             {"ObjectIdentifier": ALICE, "ObjectType": "User"}, [],
         ],
         "DumpSMSAPassword": [
             {"ObjectIdentifier": SMSA, "ObjectType": "User"}, True,
         ]},
        {"ObjectIdentifier": DB, "Properties": {"name": "DB.CORP.LOCAL"},
         "AllowedToDelegate": [APP], "HasSIDHistory": "malformed-not-a-list"},
    ]}
    groups = {"meta": {"type": "groups", "version": 5, "count": 1}, "data": [
        {"ObjectIdentifier": DA, "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"}},
    ]}
    (tmp_path / "corp_users.json").write_text(json.dumps(users))
    (tmp_path / "corp_computers.json").write_text(json.dumps(computers))
    (tmp_path / "corp_groups.json").write_text(json.dumps(groups))
    return tmp_path


def _raw_id(graph, node_id):
    return graph.nodes[node_id].metadata["raw_source_id"]


def test_delegation_and_sid_history_edges_map_to_transitions(tmp_path):
    graph = import_bloodhound(_bh_dir(tmp_path / "bh"))
    edges = {
        (edge.edge_type, _raw_id(graph, edge.source_id), _raw_id(graph, edge.target_id))
        for edge in graph.edges.values()
    }
    assert (EdgeType.ALLOWED_TO_DELEGATE, DELEGATE, APP) in edges
    assert (EdgeType.ALLOWED_TO_DELEGATE, DB, APP) in edges
    assert (EdgeType.ALLOWED_TO_ACT, ALICE, APP) in edges
    assert (EdgeType.HAS_SID_HISTORY, SID_USER, DA) in edges
    assert (EdgeType.DUMP_SMSA_PASSWORD, APP, SMSA) in edges

    tx = {(t.right, _raw_id(graph, t.source_id)): t for t in derive_transitions(graph)}
    # DELEGATE has protocol transition (trustedtoauth) -> automatable PT compromise.
    pt = tx[("AllowedToDelegate", DELEGATE)]
    assert (pt.effect, pt.technique, pt.automation) == (
        "compromise", "CONSTRAINED-DELEG-PT", AUTOMATABLE)
    # DB has no protocol transition -> still a compromise, but manual + inferred (HIGH 2).
    nopt = tx[("AllowedToDelegate", DB)]
    assert (nopt.effect, nopt.technique, nopt.automation, nopt.confidence) == (
        "compromise", None, MANUAL, "inferred")
    act = tx[("AllowedToAct", ALICE)]
    assert (act.effect, act.technique, act.automation) == ("compromise", None, MANUAL)
    sidh = tx[("HasSIDHistory", SID_USER)]
    assert (sidh.effect, sidh.technique, sidh.automation) == ("member", None, STRUCTURAL)
    smsa = tx[("DumpSMSAPassword", APP)]
    assert (smsa.effect, smsa.technique, smsa.automation) == ("credential", None, MANUAL)


def test_allowed_to_act_path_reaches_target(tmp_path):
    graph = import_bloodhound(_bh_dir(tmp_path / "bh"))
    result = find_escalations(graph, controlled=[ALICE], operator_targets=[APP])
    assert any(
        path["target"] == "APP.CORP.LOCAL"
        and [(step["right"], step["effect"]) for step in path["steps"]]
        == [("AllowedToAct", "compromise")]
        for path in result["paths"]
    )


def test_sid_history_path_reaches_tier_zero_group(tmp_path):
    graph = import_bloodhound(_bh_dir(tmp_path / "bh"))
    result = find_escalations(graph, controlled=[SID_USER])
    assert any(
        path["target"] == "DOMAIN ADMINS@CORP.LOCAL"
        and [(step["right"], step["effect"]) for step in path["steps"]]
        == [("HasSIDHistory", "member")]
        for path in result["paths"]
    )
