"""Advisory shortest supported credential path ordering."""
from types import SimpleNamespace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.validation.bloodhound_rank import BloodHoundRanker
from purplesploit.validation.bloodhound_candidates import (acl_candidate_findings,
                                                            gpo_candidate_findings)


def graph():
    g = AttackGraph()
    alice = g.add_node(NodeType.USER, "ALICE@LAB.EXAMPLE")
    bob = g.add_node(NodeType.USER, "BOB@LAB.EXAMPLE")
    da = g.add_node(NodeType.USER, "DA@LAB.EXAMPLE")
    users = g.add_node(NodeType.GROUP, "DOMAIN USERS@LAB.EXAMPLE")
    admins = g.add_node(NodeType.GROUP, "DOMAIN ADMINS@LAB.EXAMPLE")
    g.add_edge(alice.id, users.id, EdgeType.MEMBER_OF)
    g.add_edge(da.id, admins.id, EdgeType.MEMBER_OF)
    g.add_edge(users.id, bob.id, EdgeType.ACL_RIGHT,
               properties={"acl_entries": [{"right": "GenericAll"}]})
    g.add_edge(bob.id, da.id, EdgeType.ACL_RIGHT,
               properties={"acl_entries": [{"right": "AddKeyCredentialLink"}]})
    return g


def verdict(technique, eligible=True):
    return SimpleNamespace(technique=technique, eligible_for_autoexploit=eligible)


def test_shortest_supported_user_takeover_distance_and_rank():
    ranker = BloodHoundRanker(graph(), "lab.example")
    assert ranker.distance("alice") == 2
    assert ranker.distance("LAB\\bob") == 1
    assert ranker.distance("da@lab.example") == 0
    assert ranker.distance("unseen") is None
    verdicts = [verdict("SHARE-LOOT"), verdict("GENERIC-ALL"),
                verdict("ADCS-ESC1"), verdict("DCSYNC", eligible=False)]
    ranked = ranker.rank(verdicts, {
        "GENERIC-ALL": {"target": "bob"},
        "ADCS-ESC1": {"impersonate": "da"},
    })
    assert [v.technique for v in ranked] == [
        "ADCS-ESC1", "GENERIC-ALL", "SHARE-LOOT", "DCSYNC"]
    assert verdicts[-1].eligible_for_autoexploit is False


def test_unmapped_rights_and_domains_do_not_invent_a_path():
    g = AttackGraph()
    alice = g.add_node(NodeType.USER, "ALICE@LAB.EXAMPLE")
    da = g.add_node(NodeType.USER, "DA@LAB.EXAMPLE")
    admins = g.add_node(NodeType.GROUP, "DOMAIN ADMINS@LAB.EXAMPLE")
    g.add_edge(da.id, admins.id, EdgeType.MEMBER_OF)
    g.add_edge(alice.id, da.id, EdgeType.ACL_RIGHT,
               properties={"acl_entries": [{"right": "WriteDacl"}]})
    ranker = BloodHoundRanker(g, "lab.example")
    assert ranker.distance("alice") is None
    assert BloodHoundRanker(g, "other.example").distance("da") is None
    verdicts = [verdict("SHARE-LOOT"), verdict("GENERIC-ALL")]
    assert ranker.rank(verdicts, {"GENERIC-ALL": {"target": "alice"}}) == verdicts


def test_manual_acl_candidates_bind_each_direct_user_target_inside_dc_scope():
    g = AttackGraph()
    actor = g.add_node(NodeType.USER, "ALICE@LAB.EXAMPLE")
    first = g.add_node(NodeType.USER, "BOB@LAB.EXAMPLE")
    second = g.add_node(NodeType.USER, "CAROL@LAB.EXAMPLE")
    other = g.add_node(NodeType.USER, "DAVE@OTHER.EXAMPLE")
    for target in (first, second, other):
        g.add_edge(actor.id, target.id, EdgeType.ACL_RIGHT,
                   properties={"acl_entries": [{"right": (
                       "GenericWrite" if target == second else "GenericAll")}]})
    cfg = SimpleNamespace(domain="lab.example", dc_ip="192.0.2.10", username="alice")
    assert acl_candidate_findings(g, cfg, ["192.0.2.11"]) == []
    found = acl_candidate_findings(g, cfg, ["192.0.2.10"])
    assert len(found) == 5
    assert {item._overrides["target"] for item in found
            if item.technique == "GENERIC-ALL"} == {"BOB", "CAROL"}
    assert {item._overrides["victim"] for item in found
            if item.technique == "TARGETED-KERBEROAST"} == {"BOB", "CAROL"}
    assert {item.entity["principal"] for item in found
            if item.technique == "TARGETED-KERBEROAST"} == {"BOB", "CAROL"}
    assert {item._overrides["account"] for item in found
            if item.technique == "SHADOW-CREDS"} == {"BOB"}
    assert all(item.host == cfg.dc_ip for item in found)
    selected = acl_candidate_findings(
        g, cfg, ["192.0.2.10"], {"GENERIC-ALL": {"target": "chosen"}})
    assert len(selected) == 3
    assert {item.technique for item in selected} == {
        "TARGETED-KERBEROAST", "SHADOW-CREDS"}


def test_manual_group_acl_candidate_binds_self_membership_target():
    g = AttackGraph()
    actor = g.add_node(NodeType.USER, "ALICE@LAB.EXAMPLE")
    writable = g.add_node(NodeType.GROUP, "HELPDESK@LAB.EXAMPLE")
    unrelated = g.add_node(NodeType.GROUP, "EXTERNAL@OTHER.EXAMPLE")
    read_only = g.add_node(NodeType.GROUP, "READERS@LAB.EXAMPLE")
    for target, right in ((writable, "GenericWrite"),
                          (unrelated, "GenericAll"),
                          (read_only, "ReadProperty")):
        g.add_edge(actor.id, target.id, EdgeType.ACL_RIGHT,
                   properties={"acl_entries": [{"right": right}]})
    cfg = SimpleNamespace(domain="lab.example", dc_ip="192.0.2.10", username="alice")
    found = acl_candidate_findings(g, cfg, ["192.0.2.10"])
    assert [(item.technique, item.entity, item._overrides) for item in found] == [
        ("ADD-MEMBER", {"group": "HELPDESK"}, {"group": "HELPDESK"})]
    assert acl_candidate_findings(g, cfg, ["192.0.2.11"]) == []


def test_write_dacl_candidates_bind_direct_user_and_group_objects():
    g = AttackGraph()
    actor = g.add_node(NodeType.USER, "ALICE@LAB.EXAMPLE")
    user = g.add_node(NodeType.USER, "BOB@LAB.EXAMPLE")
    group = g.add_node(NodeType.GROUP, "HELPDESK@LAB.EXAMPLE")
    foreign = g.add_node(NodeType.GROUP, "OTHER@FOREIGN.EXAMPLE")
    for target in (user, group, foreign):
        g.add_edge(actor.id, target.id, EdgeType.ACL_RIGHT,
                   properties={"acl_entries": [{"right": "WriteDacl"}]})
    cfg = SimpleNamespace(domain="lab.example", dc_ip="192.0.2.10", username="alice")
    found = acl_candidate_findings(g, cfg, [cfg.dc_ip])
    assert {(item.technique, item.entity["target"], item._overrides["target"])
            for item in found} == {
        ("WRITE-DACL", "BOB", "BOB"),
        ("WRITE-DACL", "HELPDESK", "HELPDESK"),
    }


def test_gpo_candidate_requires_direct_policy_ace_and_scoped_client():
    g = AttackGraph()
    actor = g.add_node(NodeType.USER, "ALICE@LAB.EXAMPLE")
    policy = g.add_node(
        NodeType.POLICY, "WRITABLE@LAB.EXAMPLE",
        properties={"domain": "LAB.EXAMPLE", "distinguishedname":
                    "CN={31B2F340-016D-11D2-945F-00C04FB984F9},"
                    "CN=POLICIES,CN=SYSTEM,DC=LAB,DC=EXAMPLE"},
        metadata={"raw_source_id": "D1E4B204-3277-4741-85AA-BDB9B2829728"})
    other = g.add_node(
        NodeType.POLICY, "OTHER@LAB.EXAMPLE",
        properties={"domain": "LAB.EXAMPLE", "distinguishedname":
                    "CN={31B2F341-016D-11D2-945F-00C04FB984F9},"
                    "CN=POLICIES,CN=SYSTEM,DC=LAB,DC=EXAMPLE"})
    g.add_edge(actor.id, policy.id, EdgeType.ACL_RIGHT,
               properties={"acl_entries": [{"right": "GenericWrite"}]})
    g.add_edge(actor.id, other.id, EdgeType.ACL_RIGHT,
               properties={"acl_entries": [{"right": "ReadProperty"}]})
    cfg = SimpleNamespace(domain="lab.example", dc_ip="dc.lab.example", username="alice")
    params = {"GPO-ABUSE": {"linked_host": "member.lab.example"}}
    assert gpo_candidate_findings(g, cfg, ["member.lab.example"], params) == []
    assert gpo_candidate_findings(g, cfg, [cfg.dc_ip], params) == []
    found = gpo_candidate_findings(g, cfg, [cfg.dc_ip, "member.lab.example"], params)
    assert len(found) == 1
    assert found[0]._overrides == {
        "gpo_guid": "31b2f340-016d-11d2-945f-00c04fb984f9",
        "linked_host": "member.lab.example",
    }
    assert gpo_candidate_findings(
        g, cfg, [cfg.dc_ip, "member.lab.example"],
        {"GPO-ABUSE": {"linked_host": "member.lab.example",
                       "gpo_guid": "31b2f341-016d-11d2-945f-00c04fb984f9"}}) == []
