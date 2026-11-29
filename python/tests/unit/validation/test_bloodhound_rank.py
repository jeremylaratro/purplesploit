"""Advisory shortest supported credential path ordering."""
from types import SimpleNamespace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.validation.bloodhound_rank import BloodHoundRanker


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
