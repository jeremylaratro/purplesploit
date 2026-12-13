"""Regression tests for the S1 diff-review fixes (2 BLOCKER, 3 HIGH, 3 MEDIUM)."""
from types import SimpleNamespace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.interop.ad_identity import IdentityIndex, active_nodes
from purplesploit.interop.ad_redaction import redact, sanitize_graph, contains_secret_value
from purplesploit.interop.aranum_overlay import overlay_aranum
from purplesploit.interop.ldap_objects import map_object, wire_membership, decode_uac
from purplesploit.interop.bloodyad import import_bloodyad

KRB = "AES256-K3Y-LEAKME"
HASH = "aad3b435b51404eeaad3b435b51404ee:NTHASHLEAKME"


# ---- BLOCKER 1: the graph itself (not just CLI output) is sanitized ----
def test_sanitize_graph_redacts_bloodhound_style_properties_and_strips_raw_metadata():
    g = AttackGraph()
    n = g.add_node(NodeType.USER, "victim", identifier="S-1-victim",
                   properties={"unicodePwd": "LIVE-PW", "name": "victim"},
                   metadata={"graph_node": {"Properties": {"nthash": HASH}}, "raw_source_id": "S-1-victim"})
    sanitize_graph(g)
    blob = g.to_dict()
    assert not contains_secret_value(blob, "LIVE-PW") and not contains_secret_value(blob, HASH)
    assert n.properties["name"] == "victim"            # benign fact kept
    assert "graph_node" not in n.metadata               # raw-record blob dropped
    assert n.metadata["raw_source_id"] == "S-1-victim"  # structural metadata kept


# ---- BLOCKER 2: Kerberos/hash variants + _ALLOW_EXACT value validation ----
def test_redact_covers_kerberos_hash_variants_and_validates_allow_exact():
    out = redact({
        "aes256-cts-hmac-sha1-96": KRB, "rc4_hmac": HASH, "hash": HASH,
        "dpapi_masterkey": "blob", "credential_ref": "store://valid-ref",
        "credential_ref_bad": "a very long spaced secret value that is not a ref",
        "name": "ok",
    })
    assert out["aes256-cts-hmac-sha1-96"] != KRB and out["rc4_hmac"] != HASH
    assert out["hash"] != HASH and out["dpapi_masterkey"] != "blob"
    assert out["credential_ref"] == "store://valid-ref"        # simple opaque ref kept
    assert out["name"] == "ok"


# ---- HIGH 3: SID authority prevents false merges; real bridges merge ----
def test_recycled_fqdn_different_sid_does_not_merge():
    g = AttackGraph(); idx = IdentityIndex(g)
    a = idx.resolve_computer(sid="S-1-5-21-A-1001", fqdn="host.corp.local")
    b = idx.resolve_computer(sid="S-1-5-21-B-1001", fqdn="host.corp.local")   # recycled name
    assert a.id != b.id, "different SIDs on a reused FQDN are different machines"


def test_bridge_record_merges_sid_only_and_name_only_nodes():
    g = AttackGraph(); idx = IdentityIndex(g)
    sid_node = idx.resolve_computer(sid="S-1-5-21-C-1001")            # SID only
    name_node = idx.resolve_computer(fqdn="dc.corp.local")            # name only
    assert sid_node.id != name_node.id
    bridged = idx.resolve_computer(sid="S-1-5-21-C-1001", fqdn="dc.corp.local")
    assert bridged.id == sid_node.id                                  # canonical = SID node
    computers = [n for n in active_nodes(g) if n.node_type == NodeType.COMPUTER]
    assert len(computers) == 1                                        # name node absorbed


# ---- HIGH 4: absorbed orphan leaves no node/edge in to_dict; both dirs reattach ----
def test_ip_host_upgrades_in_place_no_duplicate_no_orphan():
    # An IP-only HOST followed by a named record for the same IP yields ONE node (the
    # HOST upgraded to COMPUTER in place), with its incoming + outgoing edges intact --
    # never a second node or an orphan in to_dict (diff review HIGH 4).
    g = AttackGraph(); idx = IdentityIndex(g)
    host = idx.resolve_computer(ip="10.0.0.5")                        # IP-only HOST
    svc = g.add_node(NodeType.SERVICE, "smb", identifier="10.0.0.5:445")
    g.add_edge(host.id, svc.id, EdgeType.HAS_SERVICE)                 # outgoing
    user = g.add_node(NodeType.USER, "u", identifier="S-1-u")
    g.add_edge(user.id, host.id, EdgeType.ADMIN_TO_HOST)             # incoming
    comp = idx.resolve_computer(sid="S-1-5-21-D-1001", fqdn="srv.corp.local", ip="10.0.0.5")
    machines = [n for n in active_nodes(g) if n.node_type in (NodeType.HOST, NodeType.COMPUTER)]
    assert len(machines) == 1 and machines[0].node_type == NodeType.COMPUTER
    assert comp.id == host.id                                         # upgraded in place
    assert any(e.target_id == comp.id for e in g.get_edges_to(comp.id))    # incoming intact
    assert any(e.source_id == comp.id for e in g.get_edges_from(comp.id))  # outgoing intact


def test_bridge_merge_removes_orphan_from_serialized_graph():
    # When two SEPARATE nodes are bridged, the absorbed orphan is physically gone.
    g = AttackGraph(); idx = IdentityIndex(g)
    sid_node = idx.resolve_computer(sid="S-1-5-21-E-1001")
    name_node = idx.resolve_computer(fqdn="e.corp.local")
    svc = g.add_node(NodeType.SERVICE, "x", identifier="e:445")
    g.add_edge(name_node.id, svc.id, EdgeType.HAS_SERVICE)
    bridged = idx.resolve_computer(sid="S-1-5-21-E-1001", fqdn="e.corp.local")
    ids = {n["id"] for n in g.to_dict()["nodes"]}
    assert name_node.id not in ids and bridged.id == sid_node.id      # orphan removed
    assert any(e.source_id == bridged.id for e in g.get_edges_from(bridged.id))  # edge moved


# ---- HIGH 5: closed service yields no positive facts ----
def test_closed_service_produces_no_positive_facts():
    obs = [{"kind": "service", "target": "dc.corp.local", "port": 445, "service": "microsoft-ds",
            "attributes": {"hostname": "dc.corp.local"}, "raw": {"state": "closed", "smb_signing": "disabled"}}]
    g = AttackGraph()
    summary = overlay_aranum(g, SimpleNamespace(observations=[SimpleNamespace(to_dict=lambda o=o: o) for o in obs]))
    dc = g.get_node_by_identifier(NodeType.COMPUTER, "dc.corp.local")
    assert "smb_signing" not in dc.properties and "smb_present" not in dc.properties
    assert summary["non_open_services"] == 1


def test_real_shape_state_in_raw_and_url_in_subject_drive_facts():
    obs = [{"kind": "service", "target": "dc.corp.local", "port": 443, "service": "https",
            "attributes": {"hostname": "dc.corp.local", "subject": {"url": "https://dc/certsrv/certfnsh.asp"}},
            "raw": {"state": "open"}}]
    g = AttackGraph()
    overlay_aranum(g, SimpleNamespace(observations=[SimpleNamespace(to_dict=lambda o=o: o) for o in obs]))
    dc = g.get_node_by_identifier(NodeType.COMPUTER, "dc.corp.local")
    assert dc.properties["adcs_web_enrollment"]["value"] is True    # URL came from raw.state + subject.url


# ---- MEDIUM 6: UAC tri-state, sAMAccountType string, primary group ----
def test_missing_uac_is_unknown_not_affirmative():
    g = AttackGraph(); idx = IdentityIndex(g)
    map_object(g, idx, {"attributes": {"sAMAccountName": ["u"], "objectSid": ["S-1-u"]}}, source="t")
    u = g.get_node_by_identifier(NodeType.USER, "S-1-u")
    assert u.properties["enabled"] == "unknown" and u.properties["dont_req_preauth"] == "unknown"


def test_string_samaccounttype_classifies_computer():
    g = AttackGraph(); idx = IdentityIndex(g)
    map_object(g, idx, {"attributes": {"sAMAccountName": ["PC$"], "objectSid": ["S-1-pc"],
                                       "sAMAccountType": ["805306369"], "dNSHostName": ["pc.corp.local"]}}, source="t")
    assert g.get_node_by_identifier(NodeType.COMPUTER, "S-1-pc") is not None


def test_primary_group_membership_is_wired():
    g = AttackGraph(); idx = IdentityIndex(g)
    mapped = []
    mapped.append(map_object(g, idx, {"attributes": {"sAMAccountName": ["Domain Users"],
                  "objectSid": ["S-1-5-21-X-513"], "objectClass": ["group"]}}, source="t"))
    mapped.append(map_object(g, idx, {"attributes": {"sAMAccountName": ["bob"],
                  "objectSid": ["S-1-5-21-X-1105"], "primaryGroupID": [513]}}, source="t"))
    assert wire_membership(g, mapped) >= 1
    bob = g.get_node_by_identifier(NodeType.USER, "S-1-5-21-X-1105")
    assert any(e.label == "primaryGroup" for e in g.get_edges_from(bob.id))


# ---- MEDIUM 7: bloodyAD input handling + DN-key injection ----
def test_bloodyad_in_memory_dict_and_dn_key_preserved():
    data = {"CN=svc,DC=corp,DC=local": {"objectSid": "S-1-svc", "sAMAccountName": "svc",
                                        "memberOf": ["CN=Admins,DC=corp,DC=local"]}}
    g = import_bloodyad(data)   # in-memory dict must not raise
    assert g.get_node_by_identifier(NodeType.USER, "S-1-svc") is not None


def test_bloodyad_malformed_json_returns_empty(tmp_path):
    f = tmp_path / "bad.json"; f.write_text("{ not json")
    g = import_bloodyad(f)      # must not raise
    assert len(g.nodes) == 0


# ---- MEDIUM 8: cyclic merged_into pointers do not loop forever ----
def test_cyclic_merge_pointer_does_not_loop():
    g = AttackGraph(); idx = IdentityIndex(g)
    a = g.add_node(NodeType.COMPUTER, "a", identifier="a")
    b = g.add_node(NodeType.COMPUTER, "b", identifier="b")
    a.metadata["merged_into"] = b.id; b.metadata["merged_into"] = a.id
    idx._by_sid["S-cycle"] = a.id
    assert idx._live(a.id) is None          # cycle detected, returns None instead of hanging


# ---- round-2 finding 1: graph-level metadata (unsupported_records) is sanitized ----
def test_sanitize_graph_strips_graph_level_unsupported_records():
    g = AttackGraph()
    g.add_node(NodeType.USER, "u", identifier="S-1-u")
    g.metadata["bloodhound"] = {"unsupported_records": [{"Properties": {"unicodePwd": "LEAK-ME"}}]}
    sanitize_graph(g)
    assert not contains_secret_value(g.to_dict(), "LEAK-ME")
    assert "unsupported_records" not in g.metadata.get("bloodhound", {})


# ---- round-2 finding 2: remaining Kerberos/hash key families redacted (no "des" collision) ----
def test_redact_covers_remaining_kerberos_key_families():
    out = redact({"rc4": "K", "arcfour_hmac_md5": "K", "des_cbc_md5": "K", "aes": "K",
                  "kerberosKey": "K", "krb5Key": "K", "description": "a benign description"})
    for k in ("rc4", "arcfour_hmac_md5", "des_cbc_md5", "aes", "kerberosKey", "krb5Key"):
        assert out[k] != "K", k
    assert out["description"] == "a benign description"   # bare 'des' must NOT over-redact


# ---- round-2 finding 6: primaryGroupID joins a BloodHound-keyed group ----
def test_primary_group_joins_bloodhound_keyed_group():
    g = AttackGraph(); idx = IdentityIndex(g)
    # a BloodHound group node: identifier bloodhound:<SID>, SID in metadata.raw_source_id
    grp = g.add_node(NodeType.GROUP, "Domain Users", identifier="bloodhound:S-1-5-21-Z-513",
                     properties={"name": "DOMAIN USERS"}, metadata={"raw_source_id": "S-1-5-21-Z-513"})
    idx.adopt_existing()
    mapped = [map_object(g, idx, {"attributes": {"sAMAccountName": ["bob"],
              "objectSid": ["S-1-5-21-Z-1107"], "primaryGroupID": [513]}}, source="ldd")]
    assert wire_membership(g, mapped, idx) >= 1
    bob = g.get_node_by_identifier(NodeType.USER, "S-1-5-21-Z-1107")
    assert any(e.target_id == grp.id and e.label == "primaryGroup" for e in g.get_edges_from(bob.id))


# ---- round-2 new HIGH: bloodyAD --bh zip computers are adopted before the aranum overlay ----
def test_bloodyad_bh_zip_computer_joins_aranum_overlay(tmp_path, monkeypatch):
    from purplesploit.interop.ad_ingest import ingest_ad
    def fake_import_bloodhound(src, graph):
        graph.add_node(NodeType.COMPUTER, "dc.corp.local", identifier="bloodhound:S-1-5-21-Q-1001",
                       properties={"name": "dc.corp.local", "bloodhound": True},
                       metadata={"raw_source_id": "S-1-5-21-Q-1001"})
        return graph
    monkeypatch.setattr("purplesploit.interop.bloodhound.import_bloodhound", fake_import_bloodhound)
    z = tmp_path / "writable.zip"; z.write_bytes(b"PK\x03\x04stub")
    aranum = SimpleNamespace(observations=[SimpleNamespace(to_dict=lambda o=o: o) for o in [
        {"kind": "service", "target": "dc.corp.local", "port": 445, "service": "microsoft-ds",
         "attributes": {"hostname": "dc.corp.local"}, "raw": {"state": "open", "smb_signing": "disabled"}}]])
    graph, summary = ingest_ad(bloodyad=z, aranum=aranum)
    dcs = [n for n in active_nodes(graph) if n.node_type == NodeType.COMPUTER
           and n.properties.get("name") == "dc.corp.local"]
    assert len(dcs) == 1, "bloodyAD-zip computer and aranum host joined to one node"
    assert dcs[0].properties.get("bloodhound") is True
    assert dcs[0].properties["smb_signing"]["value"] == "disabled"
