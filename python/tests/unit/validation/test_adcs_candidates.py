"""Fenced ESC1 candidate projection from Certipy and BloodHound observations."""
from dataclasses import replace

from purplesploit.core.attack_graph import AttackGraph, EdgeType, NodeType
from purplesploit.validation import adcs_candidates, autopwn, bloodhound_candidates
from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.inputs import PUBLIC_ENTITY
from purplesploit.validation.findings import NormalizedFinding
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


FIND_ESC2 = """[*] Found 1 certificate authorities
Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
Certificate Templates
  0
    Template Name : ANY-PURPOSE
    Certificate Authorities : LAB-CA
      ESC2 : Template can be used for any purpose.
  1
    Template Name : DECOY
    Certificate Authorities : LAB-CA
      ESC1 : Enrollee supplies subject.
"""


FIND_ESC3 = """Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
Certificate Templates
  0
    Template Name : AGENT
    Certificate Authorities : LAB-CA
      ESC3 : Template has Certificate Request Agent EKU set.
"""


FIND_ESC3_FULL = """Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
Certificate Templates
  0
    Template Name : AGENT
    Certificate Authorities : LAB-CA
    Extended Key Usage : Certificate Request Agent
  1
    Template Name : VICTIM-AUTH
    Certificate Authorities : LAB-CA
    Extended Key Usage : Client Authentication
    Authorized Signatures Required : 1
    Requires Manager Approval : False
        Enrollment Rights : LAB\\Domain Users
  2
    Template Name : WRONG-CA
    Certificate Authorities : OTHER-CA
    Extended Key Usage : Client Authentication
    Authorized Signatures Required : 1
    Requires Manager Approval : False
        Enrollment Rights : LAB\\Domain Users
"""


FIND_ESC4 = """Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
Certificate Templates
  0
    Template Name : WRITABLE
    Certificate Authorities : LAB-CA
      ESC4 : User has dangerous permissions.
  1
    Template Name : ESC4-LOOKALIKE
    Certificate Authorities : LAB-CA
"""


FIND_OFFICER = """[*] Found 2 certificate authorities
Certificate Authorities
  0
    CA Name : LAB-CA
    DNS Name : ca.lab.example
    Permissions
      Access Rights
        ManageCa : LAB\\Administrators
                   LAB\\lowpriv
        ManageCertificates : LAB\\Administrators
        Enroll : LAB\\Authenticated Users
  1
    CA Name : OTHER-CA
    DNS Name : other.lab.example
    Permissions
      Access Rights
        ManageCa : LAB\\Administrators
        ManageCertificates : LAB\\Administrators
Certificate Templates
  0
    Template Name : SubCA
    Certificate Authorities : LAB-CA
  1
    Template Name : Unpublished
    Certificate Authorities : OTHER-CA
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


def test_parse_esc2_is_bound_to_its_template_and_issuing_ca():
    parse = adcs_candidates.parse_esc_templates
    assert parse(FIND_ESC2, "ESC2") == [("ANY-PURPOSE", "LAB-CA", "ca.lab.example")]
    assert parse(FIND_ESC2, "ESC1") == [("DECOY", "LAB-CA", "ca.lab.example")]
    assert parse(FIND_ESC2.replace("Certificate Authorities : LAB-CA",
                                   "Certificate Authorities : OTHER-CA", 1), "ESC2") == []
    assert parse(FIND_ESC2.replace("DNS Name : ca.lab.example", "DNS Name : "), "ESC2") == []
    assert parse(FIND_ESC2.replace("ESC2 : Template can", "NOT-ESC2 : Template can"),
                 "ESC2") == []
    duplicate = FIND_ESC2.replace(
        "Certificate Templates", "    CA Name : LAB-CA\n"
        "    DNS Name : other.lab.example\nCertificate Templates")
    assert parse(duplicate, "ESC2") == []


def test_esc3_pair_requires_observed_agent_and_published_auth_template():
    parse = adcs_candidates.parse_esc3_pairs
    assert parse(FIND_ESC3, FIND_ESC3_FULL) == [
        ("AGENT", "LAB-CA", "ca.lab.example", "VICTIM-AUTH")]
    assert parse(FIND_ESC3.replace("ESC3 :", "OTHER :"), FIND_ESC3_FULL) == []
    assert parse(FIND_ESC3, FIND_ESC3_FULL.replace(
        "Authorized Signatures Required : 1", "Authorized Signatures Required : 0")) == []
    assert parse(FIND_ESC3, FIND_ESC3_FULL.replace(
        "Requires Manager Approval : False", "Requires Manager Approval : True")) == []
    assert parse(FIND_ESC3, FIND_ESC3_FULL.replace(
        "Extended Key Usage : Client Authentication", "Extended Key Usage : Code Signing")) == []
    assert parse(FIND_ESC3, FIND_ESC3_FULL.replace(
        "Certificate Authorities : LAB-CA\n    Extended Key Usage : Client Authentication",
        "Certificate Authorities : OTHER-CA\n    Extended Key Usage : Client Authentication")) == []


def test_esc3_projection_chooses_both_templates_without_selectors(tmp_path, monkeypatch):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password="test-only",
                           output_dir=tmp_path, allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    monkeypatch.setattr(adcs_candidates.probes, "_certipy_find",
                        lambda ctx, vulnerable=False: RunResult(
                            0, stdout=FIND_ESC3 if vulnerable else FIND_ESC3_FULL))
    admission = autopwn.Admission(max_hops=3, max_time=60)
    fence = autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"])
    verdicts = adcs_candidates.project_esc3_verdicts(
        ctx, _graph(), cfg, fence, {}, admission)
    assert len(verdicts) == 1 and verdicts[0].eligible_for_autoexploit
    assert verdicts[0].candidate_params == {
        "template": "AGENT", "on_behalf_template": "VICTIM-AUTH",
        "ca": "LAB-CA", "ca_host": "ca.lab.example",
        "target_host": "ca.lab.example", "impersonate": "da", "ldap_scheme": "ldap"}
    assert adcs_candidates.project_esc3_verdicts(
        ctx, _graph(), cfg, autopwn.ScopeFence.parse(hosts=["dc.lab.example"]),
        {}, admission) == []
    assert adcs_candidates.project_esc3_verdicts(
        ctx, _graph(), cfg, fence,
        {"ADCS-ESC3": {"on_behalf_template": "UNPUBLISHED"}}, admission) == []


def test_esc4_projection_requires_observed_writable_published_template(tmp_path, monkeypatch):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password="test-only",
                           output_dir=tmp_path, allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    monkeypatch.setattr(adcs_candidates.probes, "_certipy_find",
                        lambda ctx, vulnerable=False: RunResult(0, stdout=FIND_ESC4))
    admission = autopwn.Admission(max_hops=3, max_time=60)
    fence = autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"])
    verdicts = adcs_candidates.project_esc4_verdicts(
        ctx, _graph(), cfg, fence, {}, admission)
    assert len(verdicts) == 1 and verdicts[0].eligible_for_autoexploit
    assert verdicts[0].candidate_params == {
        "template": "WRITABLE", "ca": "LAB-CA", "ca_host": "ca.lab.example",
        "target_host": "ca.lab.example", "impersonate": "da", "ldap_scheme": "ldap"}
    manual_cfg = replace(cfg, allow_destructive=False)
    manual_ctx = ExecutorContext(
        manual_cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
        output_dir=tmp_path)
    manual = adcs_candidates.project_esc4_verdicts(
        manual_ctx, _graph(), manual_cfg, fence, {}, admission, require_auto=False)
    assert len(manual) == 1 and not manual[0].eligible_for_autoexploit
    assert set(manual[0].candidate_params) <= PUBLIC_ENTITY
    finding = NormalizedFinding(
        source={}, finding_id="esc4-bound", host="ca.lab.example",
        technique="ADCS-ESC4", technique_class="adcs",
        entity={"template": "WRITABLE", "ca": "LAB-CA",
                "ca_host": "ca.lab.example"})
    probe = adcs_candidates.probes.ADCSESC4Probe()
    assert probe.check(manual_ctx, finding).viable is True
    assert probe.check(manual_ctx, finding).unknown is False
    finding.entity["ca"] = "OTHER-CA"
    assert probe.check(manual_ctx, finding).viable is False
    finding.entity.clear()
    assert probe.check(manual_ctx, finding).unknown is True
    parse = adcs_candidates.parse_esc_templates
    assert parse(FIND_ESC4, "ESC4") == [("WRITABLE", "LAB-CA", "ca.lab.example")]
    assert parse(FIND_ESC4.replace("ESC4 : User", "OTHER : User"), "ESC4") == []
    assert parse(FIND_ESC4.replace("DNS Name : ca.lab.example", "DNS Name : "), "ESC4") == []
    assert parse(FIND_ESC4.replace("Certificate Authorities : LAB-CA",
                                   "Certificate Authorities : OTHER-CA", 1), "ESC4") == []
    assert adcs_candidates.project_esc4_verdicts(
        ctx, _graph(), cfg, autopwn.ScopeFence.parse(hosts=["dc.lab.example"]),
        {}, admission) == []
    assert adcs_candidates.project_esc4_verdicts(
        ctx, _graph(), cfg, fence,
        {"ADCS-ESC4": {"template": "ESC4-LOOKALIKE"}}, admission) == []


def test_parse_officer_requires_exact_ca_role_and_published_template():
    parse = adcs_candidates.parse_esc7_officer
    assert parse(FIND_OFFICER, "lowpriv") == [("LAB-CA", "ca.lab.example", "SubCA")]
    assert parse(FIND_OFFICER, "other") == []
    assert parse(FIND_OFFICER, "lowpriv", "Unpublished") == []
    assert parse(FIND_OFFICER.replace("DNS Name : ca.lab.example", "DNS Name : "),
                 "lowpriv") == []
    assert parse(FIND_OFFICER.replace(
        "ManageCertificates : LAB\\Administrators",
        "ManageCertificates : LAB\\Administrators\n                   LAB\\lowpriv", 1),
        "lowpriv") == []
    assert parse(FIND_OFFICER.replace(
        "    CA Name : OTHER-CA", "    CA Name : LAB-CA"), "lowpriv") == []


def test_officer_projection_binds_da_and_fence_without_operator_selectors(tmp_path, monkeypatch):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password="test-only",
                           output_dir=tmp_path, allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    monkeypatch.setattr(adcs_candidates.probes, "_certipy_find",
                        lambda ctx, vulnerable=False: RunResult(0, stdout=FIND_OFFICER))
    admission = autopwn.Admission(max_hops=3, max_time=60)
    fence = autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"])
    verdicts = adcs_candidates.project_esc7_officer_verdicts(
        ctx, _graph(), cfg, fence, {}, admission)
    assert len(verdicts) == 1
    verdict = verdicts[0]
    assert verdict.eligible_for_autoexploit
    assert verdict.technique == "ADCS-ESC7-OFFICER"
    assert verdict.candidate_params == {
        "ca": "LAB-CA", "ca_host": "ca.lab.example", "template": "SubCA",
        "impersonate": "da", "target_host": "dc.lab.example", "ldap_scheme": "ldap"}
    assert adcs_candidates.project_esc7_officer_verdicts(
        ctx, _graph(), cfg, autopwn.ScopeFence.parse(hosts=["dc.lab.example"]),
        {}, admission) == []
    assert adcs_candidates.project_esc7_officer_verdicts(
        ctx, _graph(), cfg, fence,
        {"ADCS-ESC7-OFFICER": {"template": "Unpublished"}}, admission) == []
    assert adcs_candidates.project_esc7_officer_verdicts(
        ctx, _graph(), cfg, fence,
        {"ADCS-ESC7-OFFICER": {"ca": "WRONG-CA"}}, admission) == []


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


def test_esc2_projection_uses_observed_template_and_da_without_selectors(tmp_path, monkeypatch):
    cfg = ValidationConfig(domain="lab.example", dc_ip="dc.lab.example",
                           username="lowpriv", password="test-only",
                           output_dir=tmp_path, allow_destructive=True)
    ctx = ExecutorContext(cfg, runner=object(), authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)
    monkeypatch.setattr(adcs_candidates.probes, "_certipy_find",
                        lambda ctx, vulnerable=False: RunResult(0, stdout=FIND_ESC2))
    admission = autopwn.Admission(max_hops=3, max_time=60)
    fence = autopwn.ScopeFence.parse(hosts=["dc.lab.example", "ca.lab.example"])
    verdicts = adcs_candidates.project_esc2_verdicts(
        ctx, _graph(), cfg, fence, {}, admission)
    assert len(verdicts) == 1 and verdicts[0].eligible_for_autoexploit
    assert verdicts[0].candidate_params == {
        "template": "ANY-PURPOSE", "ca": "LAB-CA", "ca_host": "ca.lab.example",
        "target_host": "ca.lab.example", "impersonate": "da", "ldap_scheme": "ldap"}
    assert adcs_candidates.project_esc2_verdicts(
        ctx, _graph(), cfg, autopwn.ScopeFence.parse(hosts=["dc.lab.example"]),
        {}, admission) == []
    assert adcs_candidates.project_esc2_verdicts(
        ctx, _graph(), cfg, fence,
        {"ADCS-ESC2": {"template": "DECOY"}}, admission) == []
    assert adcs_candidates.project_esc2_verdicts(
        ctx, _graph(), cfg, fence,
        {"ADCS-ESC2": {"ca": "WRONG-CA"}}, admission) == []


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
