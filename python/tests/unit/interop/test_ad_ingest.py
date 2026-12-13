"""ldapdomaindump + bloodyAD importers and the unified ingest_ad join (S1)."""
import json
from types import SimpleNamespace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.interop.ad_identity import active_nodes
from purplesploit.interop.ad_redaction import contains_secret_value
from purplesploit.interop.ldapdomaindump import import_ldapdomaindump
from purplesploit.interop.bloodyad import import_bloodyad
from purplesploit.interop.ad_ingest import ingest_ad

SENTINEL = "S3NTINEL-ldap-secret-LEAKME"
DOMAIN_SID = "S-1-5-21-111-222-333"


def _ldd_dir(tmp_path):
    users = [{
        "attributes": {
            "sAMAccountName": ["alice"], "name": ["Alice"],
            "objectSid": [f"{DOMAIN_SID}-1105"],
            "distinguishedName": ["CN=alice,CN=Users,DC=corp,DC=local"],
            "memberOf": ["CN=Help Desk,CN=Users,DC=corp,DC=local"],
            "userAccountControl": [4260352],   # NORMAL + DONT_REQ_PREAUTH(0x400000)+DONT_EXPIRE
            "servicePrincipalName": ["MSSQLSvc/db.corp.local"],
            "unicodePwd": [SENTINEL],           # secret: must be redacted
        }}]
    groups = [{
        "attributes": {
            "sAMAccountName": ["Help Desk"], "name": ["Help Desk"],
            "objectSid": [f"{DOMAIN_SID}-1200"], "objectClass": ["group"],
            "distinguishedName": ["CN=Help Desk,CN=Users,DC=corp,DC=local"],
        }}]
    computers = [{
        "attributes": {
            "sAMAccountName": ["DC01$"], "name": ["DC01"], "objectClass": ["computer"],
            "objectSid": [f"{DOMAIN_SID}-1001"],
            "dNSHostName": ["dc01.corp.local"],
            "operatingSystem": ["Windows Server 2022"],
            "userAccountControl": [532480],     # SERVER_TRUST + TRUSTED_FOR_DELEGATION(0x80000)
        }}]
    (tmp_path / "domain_users.json").write_text(json.dumps(users))
    (tmp_path / "domain_groups.json").write_text(json.dumps(groups))
    (tmp_path / "domain_computers.json").write_text(json.dumps(computers))
    return tmp_path


def test_ldapdomaindump_nodes_membership_uac_and_redaction(tmp_path):
    g = import_ldapdomaindump(_ldd_dir(tmp_path))
    alice = g.get_node_by_identifier(NodeType.USER, f"{DOMAIN_SID}-1105")
    assert alice is not None and alice.properties["dont_req_preauth"] is True   # AS-REP flag
    assert alice.properties["has_spn"] is True                                   # kerberoastable
    dc = g.get_node_by_identifier(NodeType.COMPUTER, f"{DOMAIN_SID}-1001")
    assert dc is not None and dc.properties["unconstrained_delegation"] is True
    # MEMBER_OF alice -> Help Desk wired by DN
    assert any(e.edge_type == EdgeType.MEMBER_OF for e in g.get_edges_from(alice.id))
    # the planted unicodePwd secret never reaches the graph
    assert not contains_secret_value(g.to_dict(), SENTINEL)


def test_bloodyad_json_objects_parse_and_redact(tmp_path):
    # bloodyAD --json get object: a dict keyed by DN -> attribute bags
    data = {"CN=svc,CN=Users,DC=corp,DC=local": {
        "distinguishedName": "CN=svc,CN=Users,DC=corp,DC=local",
        "objectSid": f"{DOMAIN_SID}-1301", "sAMAccountName": "svc",
        "servicePrincipalName": ["HTTP/web.corp.local"],
        "msDS-ManagedPassword": SENTINEL,   # gMSA blob: must be redacted
    }}
    f = tmp_path / "writable.json"
    f.write_text(json.dumps(data))
    g = import_bloodyad(f)
    svc = g.get_node_by_identifier(NodeType.USER, f"{DOMAIN_SID}-1301")
    assert svc is not None and svc.properties["has_spn"] is True
    assert not contains_secret_value(g.to_dict(), SENTINEL)


def test_bloodyad_routes_bloodhound_zip(tmp_path, monkeypatch):
    # a .zip is auto-detected and routed to import_bloodhound (no bespoke parsing)
    import purplesploit.interop.bloodyad as mod
    called = {}
    def fake_import_bloodhound(src, graph):
        called["src"] = str(src); return graph
    monkeypatch.setattr("purplesploit.interop.bloodhound.import_bloodhound", fake_import_bloodhound)
    z = tmp_path / "collection.zip"; z.write_bytes(b"PK\x03\x04stub")
    g = import_bloodyad(z)
    assert called.get("src", "").endswith("collection.zip")


def test_ingest_ad_joins_ldapdomaindump_and_aranum_on_one_computer(tmp_path):
    # the DC appears in BOTH ldapdomaindump (by SID+FQDN) and aranum (by FQDN) -> ONE node
    aranum_obs = SimpleNamespace(observations=[SimpleNamespace(to_dict=lambda o=o: o) for o in [
        {"kind": "host", "target": "dc01.corp.local", "attributes": {"hostname": "dc01.corp.local"}},
        {"kind": "service", "target": "dc01.corp.local", "port": 445, "service": "microsoft-ds",
         "attributes": {"state": "open", "smb_signing": "disabled"}},
    ]])
    graph, summary = ingest_ad(ldapdomaindump=_ldd_dir(tmp_path), aranum=aranum_obs)
    dcs = [n for n in active_nodes(graph) if n.node_type == NodeType.COMPUTER
           and (n.properties.get("name") == "DC01" or n.label == "dc01.corp.local")]
    assert len(dcs) == 1, "ldapdomaindump computer and aranum host joined to one node"
    dc = dcs[0]
    assert dc.properties["unconstrained_delegation"] is True      # from ldapdomaindump
    assert dc.properties["smb_signing"]["value"] == "disabled"    # from aranum overlay
    assert summary["aranum"]["services"] >= 1


def test_ad_ingest_cli_writes_redacted_graph(tmp_path):
    from purplesploit.interop.ad_ingest_cli import main
    out = tmp_path / "graph.json"
    rc = main(["--ldapdomaindump", str(_ldd_dir(tmp_path)), "-o", str(out), "--json"])
    assert rc == 0 and out.is_file()
    data = json.loads(out.read_text())
    assert data["nodes"] and SENTINEL not in out.read_text()   # final redaction net (F9)


def test_ad_ingest_cli_requires_a_source():
    from purplesploit.interop.ad_ingest_cli import main
    import pytest
    with pytest.raises(SystemExit):
        main([])
