"""Fenced ESC1 candidate projection from Certipy and BloodHound observations."""
from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.validation import adcs_candidates, autopwn, bloodhound_candidates
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors.base import (
    AuthorizedLabProvider, ExecutorContext, RunResult,
)


FIND = """[*] Found 1 certificate authorities
Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
Certificate Templates
  0
    Template Name : ESC1
    Certificate Authorities : LAB-CA
      ESC1 : Enrollee supplies subject and template allows client authentication.
  1
    Template Name : LooksLikeESC1
    Certificate Authorities : LAB-CA
"""


def _graph():
    graph = AttackGraph()
    user = graph.add_node(NodeType.USER, "DA@LAB.EXAMPLE")
    admins = graph.add_node(NodeType.GROUP, "DOMAIN ADMINS@LAB.EXAMPLE")
    graph.add_edge(user.id, admins.id, EdgeType.MEMBER_OF)
    return graph


def test_parse_requires_explicit_esc1_finding_and_issuing_ca_dns():
    assert adcs_candidates.parse_esc1(FIND) == [("ESC1", "LAB-CA", "ca.lab.example")]
    assert adcs_candidates.parse_esc1(FIND.replace("DNS Name", "Missing DNS")) == []
    assert adcs_candidates.parse_esc1(FIND.replace(
        "ESC1 : Enrollee supplies subject", "Other : Enrollee supplies subject")) == []


def test_projection_binds_fenced_ca_and_graph_da(tmp_path, monkeypatch):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password="test-only",
                           output_dir=tmp_path, allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    monkeypatch.setattr(adcs_candidates.probes, "_certipy_find",
                        lambda ctx, vulnerable=False: RunResult(0, stdout=FIND))
    admission = autopwn.Admission(max_hops=3, max_time=60)
    fence = autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"])
    verdicts = adcs_candidates.project_esc1_verdicts(
        ctx, _graph(), cfg, fence, {}, admission)
    assert len(verdicts) == 1
    verdict = verdicts[0]
    assert verdict.eligible_for_autoexploit
    assert verdict.host == "ca.lab.example"
    assert verdict.candidate_params == {
        "template": "ESC1", "ca": "LAB-CA", "ca_host": "ca.lab.example",
        "target_host": "ca.lab.example", "impersonate": "da", "ldap_scheme": "ldap"}
    assert adcs_candidates.project_esc1_verdicts(
        ctx, _graph(), cfg, autopwn.ScopeFence.parse(hosts=["dc.lab.example"]),
        {}, admission) == []


def test_projection_keeps_graph_order_for_equally_short_da_users(tmp_path, monkeypatch):
    graph = AttackGraph()
    admins = graph.add_node(NodeType.GROUP, "DOMAIN ADMINS@LAB.EXAMPLE")
    for name in ("zulu", "alpha", "administrator"):
        user = graph.add_node(NodeType.USER, f"{name.upper()}@LAB.EXAMPLE")
        graph.add_edge(user.id, admins.id, EdgeType.MEMBER_OF)
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password="test-only",
                           output_dir=tmp_path, allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    monkeypatch.setattr(adcs_candidates.probes, "_certipy_find",
                        lambda ctx, vulnerable=False: RunResult(0, stdout=FIND))
    verdicts = adcs_candidates.project_esc1_verdicts(
        ctx, graph, cfg,
        autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"]),
        {}, autopwn.Admission(max_hops=3, max_time=60))
    assert [v.candidate_params["impersonate"] for v in verdicts] == [
        "zulu", "alpha", "administrator"]
    def account_read(ctx, ldap_filter, attributes):
        account = ldap_filter.split("=", 1)[1].rstrip(")")
        lockout = "5" if account == "zulu" else "0"
        return RunResult(0, stdout=(
            f"[+] Response for object: CN={account}\n"
            f"sAMAccountName {account}\n"
            "userAccountControl 66048\n"
            f"lockoutTime {lockout}\n"))
    monkeypatch.setattr(adcs_candidates.probes, "_ldap_query", account_read)
    prioritized = adcs_candidates.project_esc1_verdicts(
        ctx, graph, cfg,
        autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"]),
        {}, autopwn.Admission(max_hops=3, max_time=60))
    assert [v.candidate_params["impersonate"] for v in prioritized] == [
        "alpha", "administrator", "zulu"]


def test_da_membership_projects_fenced_dcsync_candidate(tmp_path):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="da", password="test-only", output_dir=tmp_path,
                           allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    admission = autopwn.Admission(max_hops=3, max_time=60)
    verdicts = bloodhound_candidates.project_da_verdicts(
        ctx, _graph(), cfg,
        autopwn.ScopeFence.parse(hosts=["dc.lab.example"]), {}, admission)
    assert len(verdicts) == 1
    assert verdicts[0].technique == "DCSYNC"
    assert verdicts[0].host == "dc.lab.example"
    assert verdicts[0].eligible_for_autoexploit
    assert verdicts[0].candidate_params == {"dc_host": "dc.lab.example"}
    assert bloodhound_candidates.project_da_verdicts(
        ctx, _graph(), cfg, autopwn.ScopeFence.parse(hosts=["other.lab.example"]),
        {}, admission) == []
