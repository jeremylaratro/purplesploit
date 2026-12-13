"""aranum Windows/AD host-service overlay + canonical identity + redaction (S1)."""
from pathlib import Path
from types import SimpleNamespace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.interop.ad_identity import IdentityIndex, active_nodes
from purplesploit.interop.ad_redaction import contains_secret_value
from purplesploit.interop.aranum_overlay import overlay_aranum
from purplesploit.interop.aranum import import_aranum_bundle

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "aranum"

SENTINEL_PW = "S3NTINEL-laps-pw-LEAKME"


def _bundle(observations):
    return SimpleNamespace(observations=[SimpleNamespace(to_dict=lambda o=o: o) for o in observations])


def _windows_dc_observations():
    host = {"kind": "host", "target": "192.0.2.5", "attributes": {"hostname": "dc01.corp.local"}}
    def svc(port, service, **attrs):
        return {"kind": "service", "target": "dc01.corp.local", "port": port,
                "protocol": "tcp", "service": service, "attributes": {"state": "open", **attrs}}
    return [
        host,
        svc(445, "microsoft-ds", smb_signing="disabled"),
        svc(389, "ldap"),
        svc(636, "ldaps"),
        svc(1433, "ms-sql-s"),
        svc(88, "kerberos"),
        # ADCS web enrollment (ESC8 surface) + a planted secret attribute to redact
        svc(443, "https", path="/certsrv/certfnsh.asp", **{"ms-mcs-admpwd": SENTINEL_PW}),
    ]


def test_overlay_derives_windows_ad_service_facts():
    g = AttackGraph()
    summary = overlay_aranum(g, _bundle(_windows_dc_observations()))
    assert summary["hosts"] == 1 and summary["services"] >= 6
    dc = g.get_node_by_identifier(NodeType.COMPUTER, "dc01.corp.local")
    assert dc is not None, "aranum host resolved to a canonical COMPUTER by FQDN"
    p = dc.properties
    assert p["smb_present"]["value"] is True
    assert p["smb_signing"]["value"] == "disabled"          # relay-to-SMB precondition
    assert p["ldap_present"]["value"] is True
    assert p["ldaps_present"]["value"] is True
    assert p["mssql_present"]["value"] is True
    assert p["kerberos_present"]["value"] is True
    assert p["adcs_web_enrollment"]["value"] is True         # ESC8 target
    # missing data is 'unknown', never 'safe' (design F11)
    assert p["ldap_signing"]["value"] == "unknown"
    # HAS_SERVICE edges attach to the computer
    assert len(g.get_edges_by_type(EdgeType.HAS_SERVICE)) >= 6


def test_overlay_redacts_secret_attributes():
    g = AttackGraph()
    overlay_aranum(g, _bundle(_windows_dc_observations()))
    blob = g.to_dict()
    assert not contains_secret_value(blob, SENTINEL_PW), "planted LAPS secret must not reach the graph"


def test_overlay_joins_existing_bloodhound_computer_not_duplicate():
    # A BloodHound computer already exists (by SID + FQDN); the aranum overlay (FQDN
    # only) must attach its facts to THAT node, not create a second one (design F8).
    g = AttackGraph()
    index = IdentityIndex(g)
    bh = index.resolve_computer(sid="S-1-5-21-1-2-3-1001", fqdn="dc01.corp.local",
                                properties={"bloodhound": True})
    overlay_aranum(g, _bundle(_windows_dc_observations()), index=index)
    computers = [n for n in active_nodes(g) if n.node_type == NodeType.COMPUTER
                 and n.label == "dc01.corp.local"]
    assert len(computers) == 1, "aranum host joined the existing BloodHound computer"
    joined = computers[0]
    assert joined.properties.get("bloodhound") is True          # BloodHound fact kept
    assert joined.properties["smb_signing"]["value"] == "disabled"  # aranum fact joined
    assert "192.0.2.5" in joined.metadata["aliases"]["ips"]      # IP recorded as alias


def test_overlay_ip_only_host_stays_unattributed_host():
    g = AttackGraph()
    obs = [{"kind": "service", "target": "192.0.2.9", "port": 445, "service": "microsoft-ds",
            "attributes": {"state": "open"}}]
    overlay_aranum(g, _bundle(obs))
    # no FQDN/SID -> an honest HOST, not a COMPUTER falsely attributed to AD
    assert g.get_node_by_identifier(NodeType.HOST, "192.0.2.9") is not None
    assert g.get_node_by_identifier(NodeType.COMPUTER, "192.0.2.9") is None


def test_overlay_runs_on_real_aranum_bundle():
    # end-to-end with the actual importer, proving the overlay consumes real output
    bundle = import_aranum_bundle(FIXTURES / "network")
    g = AttackGraph()
    summary = overlay_aranum(g, bundle)
    assert summary["hosts"] >= 1 and summary["services"] >= 1
    # dual.example.test is present in the fixture; resolved by FQDN
    assert g.get_node_by_identifier(NodeType.COMPUTER, "dual.example.test") is not None
