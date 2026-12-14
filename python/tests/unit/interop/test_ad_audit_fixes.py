"""Regression tests for the multi-model Claude audit fixes (13DEC2026).

Each test corresponds to a verified defect from docs/reviews/AD-ENGINE-CLAUDE-AUDIT-13DEC2026.md.
"""
import json
from types import SimpleNamespace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.interop.ad_redaction import redact, sanitize_graph, contains_secret_value, _is_simple_safe
from purplesploit.interop.ad_identity import IdentityIndex, active_nodes
from purplesploit.interop.ad_ingest import ingest_ad
from purplesploit.interop.aranum_overlay import overlay_aranum
from purplesploit.validation.ad_classify import classify
from purplesploit.validation.ad_playbook import validate_playbook, run_playbook, SCHEMA_VERSION

SENT = "Hunter2Pass-LEAKME"


# ---- A/14/15: value-borne secret redaction ----
def test_value_embedded_secrets_scrubbed():
    out = redact({"url": f"https://admin:{SENT}@dc/certsrv/", "banner": f"password: {SENT}",
                  "line": f'cpassword="{SENT}"'})
    assert not contains_secret_value(out, SENT)


def test_is_simple_safe_rejects_credential_shaped_values():
    assert _is_simple_safe("corp.local") is True
    assert _is_simple_safe("aad3b435b51404eeaad3b435b51404ee") is False     # NT hash (hex)
    assert _is_simple_safe("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=") is False  # base64-ish


def test_sanitize_strips_raw_keys_from_node_and_edge_properties():
    g = AttackGraph()
    n = g.add_node(NodeType.USER, "u", identifier="S-u",
                   properties={"raw": {"nthash": SENT}, "name": "u"})
    svc = g.add_node(NodeType.SERVICE, "s", identifier="s1")
    g.add_edge(n.id, svc.id, EdgeType.HAS_SERVICE, properties={"raw_record": {"password": SENT}})
    sanitize_graph(g)
    assert not contains_secret_value(g.to_dict(), SENT)


def test_sanitize_scrubs_secret_in_node_label():
    # node.label is surfaced verbatim in the graph JSON, escalation labels, explanations and report
    # commands; a credential carried in an object name must not survive the redaction boundary.
    g = AttackGraph()
    g.add_node(NodeType.USER, f"password={SENT}", identifier="S-lbl",
               properties={"name": f"password={SENT}"})
    sanitize_graph(g)
    assert not contains_secret_value(g.to_dict(), SENT)
    assert all(SENT not in (node.label or "") for node in g.nodes.values())


def test_aranum_overlay_does_not_store_raw_attribute_bag():
    obs = [{"kind": "service", "target": "dc.corp.local", "port": 443, "service": "https",
            "attributes": {"hostname": "dc.corp.local", "url": f"https://a:{SENT}@dc/certsrv/",
                           "subject": {"url": f"https://a:{SENT}@dc/certsrv/"}},
            "raw": {"state": "open", "line": f'cpassword="{SENT}"'}}]
    g = AttackGraph()
    overlay_aranum(g, SimpleNamespace(observations=[SimpleNamespace(to_dict=lambda o=o: o) for o in obs]))
    assert not contains_secret_value(g.to_dict(), SENT)


# ---- C/16: BloodHound <-> ldapdomaindump join ----
def test_bloodhound_ldapdomaindump_join_one_node(tmp_path):
    DOM = "S-1-5-21-1-2-3"
    bh = tmp_path / "bh"; bh.mkdir(); ldd = tmp_path / "ldd"; ldd.mkdir()
    (bh / "u.json").write_text(json.dumps({"meta": {"type": "users", "version": 5},
        "data": [{"ObjectIdentifier": f"{DOM}-1105", "Properties": {"name": "ALICE@CORP.LOCAL"}}]}))
    (ldd / "domain_users.json").write_text(json.dumps(
        [{"attributes": {"sAMAccountName": ["alice"], "objectSid": [f"{DOM}-1105"],
                         "distinguishedName": ["CN=alice,DC=corp"]}}]))
    g, _ = ingest_ad(bloodhound=str(bh), ldapdomaindump=str(ldd))
    assert len([n for n in active_nodes(g) if n.node_type == NodeType.USER]) == 1


# ---- 17: SID-less record must not merge two different-SID machines ----
def test_sidless_record_does_not_bridge_two_different_sid_machines():
    g = AttackGraph(); idx = IdentityIndex(g)
    dc = idx.resolve_computer(sid="S-1-5-21-A-1001", fqdn="dc01.corp.local")
    ws = idx.resolve_computer(sid="S-1-5-21-A-1002", ip="10.0.0.5")
    # an aranum record naming dc01 by fqdn AND 10.0.0.5 by ip must NOT merge DC and WS
    idx.resolve_computer(fqdn="dc01.corp.local", ip="10.0.0.5")
    comps = [n for n in active_nodes(g) if n.node_type == NodeType.COMPUTER]
    assert len(comps) == 2, "different-SID machines must stay separate"


# ---- D + 9 + B + 10: run_playbook / validate hardening ----
def test_run_playbook_fail_closed_without_registry():
    calls = []
    class NoReg:
        def run(self, c, r, *, target_or_finding=None, confirm_destructive=False, **k):
            calls.append(c); return SimpleNamespace(public={"status": "complete"})
    pb = {"schema": SCHEMA_VERSION, "steps": [{"order": 1, "capability_id": "validation/X",
          "automation": "automatable", "params": {}}]}
    run_playbook(pb, NoReg(), object(), execute=True, confirmed_steps={0})
    assert calls == []   # no registry -> verify-nothing -> run nothing


def test_confirmed_steps_bool_is_not_an_index():
    calls = []
    class B:
        registry = {"validation/X"}
        def run(self, c, r, *, target_or_finding=None, confirm_destructive=False, **k):
            calls.append((c, confirm_destructive)); return SimpleNamespace(public={"status": "complete"})
    pb = {"schema": SCHEMA_VERSION, "steps": [{"order": 1, "capability_id": "validation/X",
          "automation": "automatable", "params": {}}]}
    run_playbook(pb, B(), object(), execute=True, confirmed_steps={False})  # False != index 0
    assert calls == []


def test_validate_rejects_trailing_newline_and_bad_order():
    assert validate_playbook({"schema": SCHEMA_VERSION,
        "steps": [{"order": 1, "capability_id": "validation/X\n", "params": {}}]}) != []
    assert any("order" in e for e in validate_playbook({"schema": SCHEMA_VERSION,
        "steps": [{"order": "a", "capability_id": "validation/X", "params": {}}]}))


def test_run_playbook_reads_public_job_result_without_dot_public():
    # the real broker returns a PublicJobResult (no .public) -> on_fail:stop must still fire
    calls = []
    class RealishResult:
        def __init__(self, status): self.status = status
        def to_dict(self): return {"status": self.status}
    class B:
        registry = {"validation/A", "validation/B"}
        def run(self, c, r, *, target_or_finding=None, confirm_destructive=False, **k):
            calls.append(c); return RealishResult("error" if c.endswith("A") else "complete")
    pb = {"schema": SCHEMA_VERSION, "steps": [
        {"order": 1, "capability_id": "validation/A", "automation": "automatable", "on_fail": "stop", "params": {}},
        {"order": 2, "capability_id": "validation/B", "automation": "automatable", "params": {}}]}
    run_playbook(pb, B(), object(), execute=True, confirmed_steps={0, 1})
    assert calls == ["validation/A"]   # stop fired on the error read from .to_dict()


# ---- 4/8: classification reads alias SIDs + RID-500, and the isdc key ----
# ---- fix-review NEW-1: value scrub is not quadratic (ReDoS) ----
def test_value_scrub_is_linear_on_large_input():
    import time
    big = "a0.-" * 50000   # 200KB run of [a-z0-9.-] with no "://"
    t = time.time(); redact({"description": big}); dt = time.time() - t
    assert dt < 1.0, f"value scrub took {dt:.2f}s (ReDoS regression)"


# ---- fix-review residual #1: free-text keys scrub bare creds; GUIDs elsewhere survive ----
def test_freetext_keys_scrub_bare_credentials():
    nt = "aad3b435b51404eeaad3b435b51404ee"
    out = redact({"description": nt, "info": f"{nt}:31d6cfe0d16ae931b73c59d7e0c089c0",
                  "comment": "set password P@ssw0rd123 last may"})
    assert not contains_secret_value(out, nt)
    assert not contains_secret_value(out, "P@ssw0rd123")
    # a GUID-shaped hex under a NON-free-text key must NOT be over-redacted
    assert redact({"objectguid": nt})["objectguid"] == nt


# ---- fix-review NEW-2: steps execute in numeric order, not lexicographic ----
def test_run_playbook_numeric_step_order():
    order = []
    class B:
        registry = {f"validation/S{i}" for i in (1, 2, 3, 10, 20)}
        def run(self, c, r, *, target_or_finding=None, confirm_destructive=False, **k):
            order.append(int(c.split("/S")[1])); return SimpleNamespace(public={"status": "complete"})
    steps = [{"order": o, "capability_id": f"validation/S{o}", "automation": "automatable", "params": {}}
             for o in (1, 2, 10, 3, 20)]
    run_playbook({"schema": SCHEMA_VERSION, "steps": steps}, B(), object(),
                 execute=True, confirmed_steps=set(range(5)))
    assert order == [1, 2, 3, 10, 20]


def test_classify_tier0_via_alias_sid_and_rid_500():
    g = AttackGraph()
    # an ldapdomaindump-style node keeps its SID in metadata.aliases.sids
    g.add_node(NodeType.USER, "Administrator", identifier="admin",
               metadata={"aliases": {"sids": ["S-1-5-21-1-1-1-500"], "names": [], "ips": []}})
    c = classify(g, controlled=[])
    assert c["counts"]["high_value"] == 1   # RID-500 via alias SID
