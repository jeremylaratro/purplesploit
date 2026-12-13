"""End-to-end: ad-ingest CLI -> graph + escalation paths + recommended playbooks (S2-S4)."""
import json

from purplesploit.interop.ad_ingest_cli import main

DOM = "S-1-5-21-9-9-9"
ALICE, SVC, HELP, DA = f"{DOM}-1105", f"{DOM}-1106", f"{DOM}-1200", f"{DOM}-512"


def _bh_dir(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    users = {"meta": {"type": "users", "version": 5, "count": 2}, "data": [
        {"ObjectIdentifier": ALICE, "Properties": {"name": "ALICE@CORP.LOCAL"}},
        {"ObjectIdentifier": SVC, "Properties": {"name": "SVC@CORP.LOCAL"},
         "Aces": [{"PrincipalSID": ALICE, "PrincipalType": "User", "RightName": "GenericAll"}]},
    ]}
    groups = {"meta": {"type": "groups", "version": 5, "count": 2}, "data": [
        {"ObjectIdentifier": HELP, "Properties": {"name": "HELP DESK@CORP.LOCAL"},
         "Members": [{"ObjectIdentifier": SVC, "ObjectType": "User"}]},
        {"ObjectIdentifier": DA, "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True},
         "Aces": [{"PrincipalSID": HELP, "PrincipalType": "Group", "RightName": "WriteDacl"}]},
    ]}
    (tmp_path / "corp_users.json").write_text(json.dumps(users))
    (tmp_path / "corp_groups.json").write_text(json.dumps(groups))
    return tmp_path


def test_cli_ingest_analyze_and_recommend_playbooks(tmp_path):
    bh = _bh_dir(tmp_path / "bh")
    graph_out = tmp_path / "graph.json"
    paths_out = tmp_path / "paths.json"
    pb_out = tmp_path / "playbooks.json"
    rc = main(["--bloodhound", str(bh), "--controlled", ALICE,
               "-o", str(graph_out), "--escalations", str(paths_out),
               "--playbooks", str(pb_out)])
    assert rc == 0
    # graph JSON (consumed by the attack-path page) is well-formed
    graph = json.loads(graph_out.read_text())
    assert graph["nodes"] and graph["edges"]
    # escalation paths: alice -> Domain Admins found
    paths = json.loads(paths_out.read_text())
    assert paths["path_count"] >= 1
    p = paths["paths"][0]
    assert p["start"].startswith("ALICE") and "DOMAIN ADMINS" in p["target"].upper()
    rights = {s["right"] for s in p["steps"]}
    assert {"GenericAll", "MemberOf", "WriteDacl"} <= rights
    # recommended playbooks (consumed by the tasker page): runnable registry steps
    pbs = json.loads(pb_out.read_text())["playbooks"]
    assert pbs and all(s["capability_id"].startswith("validation/") for s in pbs[0]["steps"])
