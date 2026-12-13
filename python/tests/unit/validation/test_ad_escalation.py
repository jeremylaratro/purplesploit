"""S2 AD escalation analysis: transition catalog + classification + search."""
from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.validation.ad_classify import classify
from purplesploit.validation.ad_transitions import derive_transitions, STRUCTURAL, AUTOMATABLE
from purplesploit.validation.ad_search import find_escalations

DOM = "S-1-5-21-1-2-3"


def _acl(g, src, tgt, right):
    g.add_edge(src, tgt, EdgeType.ACL_RIGHT, properties={"acl_entries": [{"right": right}]})


def _lab_graph():
    """alice -(GenericAll)-> svc ; svc memberOf Help Desk ; Help Desk -(WriteDacl)-> DA group."""
    g = AttackGraph()
    alice = g.add_node(NodeType.USER, "alice", identifier=f"{DOM}-1105",
                       metadata={"raw_source_id": f"{DOM}-1105"})
    svc = g.add_node(NodeType.USER, "svc", identifier=f"{DOM}-1106", metadata={"raw_source_id": f"{DOM}-1106"})
    helpdesk = g.add_node(NodeType.GROUP, "Help Desk", identifier=f"{DOM}-1200", metadata={"raw_source_id": f"{DOM}-1200"})
    da = g.add_node(NodeType.GROUP, "Domain Admins", identifier=f"{DOM}-512",
                    properties={"name": "Domain Admins", "admincount": 1}, metadata={"raw_source_id": f"{DOM}-512"})
    _acl(g, alice.id, svc.id, "GenericAll")
    g.add_edge(svc.id, helpdesk.id, EdgeType.MEMBER_OF)
    _acl(g, helpdesk.id, da.id, "WriteDacl")
    return g, alice, svc, helpdesk, da


def test_classification_separates_controlled_from_high_value():
    g, alice, svc, helpdesk, da = _lab_graph()
    c = classify(g, controlled=[f"{DOM}-1105"])
    assert alice.id in c["controlled"]
    assert da.id in c["high_value"]            # Domain Admins RID -512
    assert da.id not in c["controlled"]        # a DA group we don't own is a TARGET, not a start


def test_search_finds_owned_to_da_path_with_structural_membership():
    g, alice, svc, helpdesk, da = _lab_graph()
    result = find_escalations(g, controlled=[f"{DOM}-1105"])
    assert result["path_count"] >= 1
    path = result["paths"][0]
    assert path["start"] == "alice" and path["target"] == "Domain Admins"
    rights = [s["right"] for s in path["steps"]]
    assert "GenericAll" in rights and "MemberOf" in rights and "WriteDacl" in rights
    # the MemberOf step is structural (zero exploit cost), the ACL steps are real hops
    assert any(s["automation"] == STRUCTURAL for s in path["steps"] if s["right"] == "MemberOf")


def test_dcsync_requires_both_replication_rights():
    g = AttackGraph()
    u = g.add_node(NodeType.USER, "u", identifier=f"{DOM}-1300", metadata={"raw_source_id": f"{DOM}-1300"})
    dom = g.add_node(NodeType.DOMAIN, "corp.local", identifier=DOM,
                     properties={"highvalue": True}, metadata={"raw_source_id": DOM})
    _acl(g, u.id, dom.id, "GetChanges")        # only one replication right
    ts = {(t.effect) for t in derive_transitions(g)}
    assert "dcsync" not in ts                  # partial -> no DCSync transition
    _acl(g, u.id, dom.id, "GetChangesAll")      # now both
    assert any(t.effect == "dcsync" and t.technique == "DCSYNC" for t in derive_transitions(g))


def test_owns_maps_to_write_dacl_not_write_owner():
    g = AttackGraph()
    a = g.add_node(NodeType.USER, "a", identifier="S-a", metadata={"raw_source_id": "S-a"})
    b = g.add_node(NodeType.USER, "b", identifier="S-b", metadata={"raw_source_id": "S-b"})
    _acl(g, a.id, b.id, "Owns")
    techniques = {t.technique for t in derive_transitions(g)}
    assert "WRITE-DACL" in techniques and "WRITE-OWNER" not in techniques


def test_genericwrite_on_group_is_add_member_not_full_control():
    g = AttackGraph()
    a = g.add_node(NodeType.USER, "a", identifier="S-a", metadata={"raw_source_id": "S-a"})
    grp = g.add_node(NodeType.GROUP, "g", identifier="S-g", metadata={"raw_source_id": "S-g"})
    _acl(g, a.id, grp.id, "GenericWrite")
    techniques = {t.technique for t in derive_transitions(g)}
    assert "ADD-MEMBER" in techniques and "GENERIC-ALL" not in techniques


def test_no_controlled_yields_no_paths():
    g, *_ = _lab_graph()
    result = find_escalations(g, controlled=[])    # nothing owned -> nothing to search from
    assert result["path_count"] == 0


# ---- cyber review S2-S5 HIGH 2: control-only rights must not chain to compromise ----
def test_writedacl_over_da_member_does_not_auto_compromise_domain_admins():
    # alice -WriteDacl-> dauser ; dauser MemberOf Domain Admins.
    # WriteDacl is CONTROL only: it must NOT let alice assume dauser's DA membership.
    g = AttackGraph()
    alice = g.add_node(NodeType.USER, "alice", identifier=f"{DOM}-1105", metadata={"raw_source_id": f"{DOM}-1105"})
    dauser = g.add_node(NodeType.USER, "dauser", identifier=f"{DOM}-1107", metadata={"raw_source_id": f"{DOM}-1107"})
    da = g.add_node(NodeType.GROUP, "Domain Admins", identifier=f"{DOM}-512",
                    properties={"name": "Domain Admins"}, metadata={"raw_source_id": f"{DOM}-512"})
    _acl(g, alice.id, dauser.id, "WriteDacl")
    g.add_edge(dauser.id, da.id, EdgeType.MEMBER_OF)
    result = find_escalations(g, controlled=[f"{DOM}-1105"])
    da_paths = [p for p in result["paths"] if p["target"] == "Domain Admins"]
    assert da_paths == [], "WriteDacl alone must not chain through dauser to Domain Admins"
    # controlling dauser IS reported, but as a 'control' finding, not a compromise
    du_paths = [p for p in result["paths"] if p["target"] == "dauser"]  # not high-value -> not a target
    assert du_paths == []


def test_genericall_over_da_member_does_chain():
    # GenericAll IS compromise-class: alice -GenericAll-> dauser (MemberOf DA) -> DA reachable
    g = AttackGraph()
    alice = g.add_node(NodeType.USER, "alice", identifier=f"{DOM}-1105", metadata={"raw_source_id": f"{DOM}-1105"})
    dauser = g.add_node(NodeType.USER, "dauser", identifier=f"{DOM}-1107", metadata={"raw_source_id": f"{DOM}-1107"})
    da = g.add_node(NodeType.GROUP, "Domain Admins", identifier=f"{DOM}-512",
                    properties={"name": "Domain Admins"}, metadata={"raw_source_id": f"{DOM}-512"})
    _acl(g, alice.id, dauser.id, "GenericAll")
    g.add_edge(dauser.id, da.id, EdgeType.MEMBER_OF)
    result = find_escalations(g, controlled=[f"{DOM}-1105"])
    assert any(p["target"] == "Domain Admins" and p["terminal_compromised"] for p in result["paths"])


# ---- HIGH 3: type-specific / read-only right handling ----
def test_genericwrite_on_domain_is_not_kerberoast():
    g = AttackGraph()
    u = g.add_node(NodeType.USER, "u", identifier="S-u", metadata={"raw_source_id": "S-u"})
    dom = g.add_node(NodeType.DOMAIN, "corp", identifier=DOM, metadata={"raw_source_id": DOM})
    _acl(g, u.id, dom.id, "GenericWrite")
    techniques = {t.technique for t in derive_transitions(g)}
    assert "TARGETED-KERBEROAST" not in techniques   # domain is not a user


def test_read_only_right_is_not_a_transition():
    g = AttackGraph()
    a = g.add_node(NodeType.USER, "a", identifier="S-a", metadata={"raw_source_id": "S-a"})
    b = g.add_node(NodeType.GROUP, "b", identifier="S-b", metadata={"raw_source_id": "S-b"})
    _acl(g, a.id, b.id, "ReadProperty")
    assert derive_transitions(g) == []               # read-only -> no escalation edge


def test_unknown_right_is_advisory_not_automatable():
    from purplesploit.validation.ad_transitions import ADVISORY
    g = AttackGraph()
    a = g.add_node(NodeType.USER, "a", identifier="S-a", metadata={"raw_source_id": "S-a"})
    b = g.add_node(NodeType.USER, "b", identifier="S-b", metadata={"raw_source_id": "S-b"})
    _acl(g, a.id, b.id, "SomeFutureRight")
    assert all(t.automation == ADVISORY for t in derive_transitions(g))


# ---- MEDIUM 6: tier-0 name classification is exact + group-only ----
def test_lookalike_account_not_classified_high_value():
    g = AttackGraph()
    g.add_node(NodeType.USER, "Domain Admins Audit", identifier="S-x",
               properties={"name": "Domain Admins Audit"}, metadata={"raw_source_id": "S-x"})
    c = classify(g, controlled=[])
    assert c["counts"]["high_value"] == 0            # exact-match + group-type only
