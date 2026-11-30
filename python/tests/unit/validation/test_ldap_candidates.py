"""Observed LDAP accounts become separate, scoped operator candidates."""
from types import SimpleNamespace

from purplesploit.validation import ldap_candidates
from purplesploit.validation.executors.base import RunResult


def _ctx():
    return SimpleNamespace(config=SimpleNamespace(
        dc_ip="192.0.2.10", has_credentials=lambda: True))


def test_observed_account_rows_are_split_and_bound(monkeypatch):
    calls = []
    def query(_ctx, ldap_filter, _attributes):
        calls.append(ldap_filter)
        if "4194304" in ldap_filter:
            output = """LDAP 192.0.2.10 389 [+] LAB\\analyst:password
[+] Response for object: CN=reader,DC=lab
sAMAccountName reader
userAccountControl 4260352
[+] Response for object: CN=ordinary,DC=lab
sAMAccountName ordinary
userAccountControl 512
"""
        else:
            output = """[+] Response for object: CN=svc_a,DC=lab
sAMAccountName svc_a
servicePrincipalName MSSQLSvc/sql.lab:1433
[+] Response for object: CN=krbtgt,DC=lab
sAMAccountName krbtgt
servicePrincipalName kadmin/changepw
[+] Response for object: CN=MACHINE,DC=lab
sAMAccountName MACHINE$
servicePrincipalName HOST/machine.lab
"""
        return RunResult(returncode=0, stdout=output)
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", query)
    found = ldap_candidates.account_candidates(_ctx(), ["192.0.2.10"])
    assert found == [
        {"technique": "ASREP", "host": "192.0.2.10", "params": {"principal": "reader"}},
        {"technique": "KERBEROAST", "host": "192.0.2.10", "params": {"principal": "svc_a"}},
    ]
    assert len(calls) == 2


def test_out_of_scope_or_failed_reads_produce_no_candidate(monkeypatch):
    calls = []
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query",
                        lambda *_args: calls.append(True) or RunResult(
                            returncode=1, stdout="[+] Response for object: CN=x\nsAMAccountName x\n"
                                                 "userAccountControl 4260352"))
    assert ldap_candidates.account_candidates(_ctx(), ["192.0.2.11"]) == []
    assert calls == []
    assert ldap_candidates.account_candidates(_ctx(), ["192.0.2.10"]) == []


def test_malformed_or_banner_only_output_is_ignored(monkeypatch):
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", lambda *_args:
                        RunResult(returncode=0, stdout=(
                            "LDAP 192.0.2.10 389 [+] LAB\\sAMAccountName:secret\n"
                            "[+] Response for object: CN=invalid,DC=lab\n"
                            "userAccountControl 4260352\n")))
    assert ldap_candidates.account_candidates(_ctx(), ["192.0.2.10"]) == []


def test_laps_candidates_match_scoped_member_without_revealing_password(monkeypatch):
    transcript = """[+] Response for object: CN=MEMBER1,DC=lab
sAMAccountName MEMBER1$
dNSHostName member1.lab.example
ms-Mcs-AdmPwd private-secret-1
[+] Response for object: CN=MEMBER2,DC=lab
sAMAccountName MEMBER2$
dNSHostName member2.lab.example
msLAPS-Password private-secret-2
"""
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", lambda *_args:
                        RunResult(returncode=0, stdout=transcript))
    resolve = lambda host: ({"192.0.2.20"} if host == "member1.lab.example"
                            else {"192.0.2.21"} if host == "member2.lab.example"
                            else {host})
    found = ldap_candidates.computer_candidates(
        _ctx(), ["192.0.2.20", "192.0.2.99"], resolve=resolve)
    assert found == [{"technique": "LAPS", "host": "192.0.2.20",
                      "params": {"target_host": "192.0.2.20", "computer_name": "MEMBER1"}}]
    assert "private-secret" not in repr(found)


def test_laps_candidate_read_failure_or_missing_value_is_inconclusive(monkeypatch):
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", lambda *_args:
                        RunResult(returncode=0, stdout=(
                            "[+] Response for object: CN=MEMBER1,DC=lab\n"
                            "sAMAccountName MEMBER1$\n"
                            "dNSHostName member1.lab.example\n")))
    assert ldap_candidates.computer_candidates(
        _ctx(), ["member1.lab.example"], resolve=lambda _: set()) == []


def test_laps_probe_uses_observed_computer_name_for_ip_target(monkeypatch):
    from purplesploit.validation.findings import NormalizedFinding
    seen = []
    def query(_ctx, ldap_filter, _attrs):
        seen.append(ldap_filter)
        return RunResult(returncode=0, stdout=(
            "[+] Response for object: CN=MEMBER1,DC=lab\n"
            "sAMAccountName MEMBER1$\nms-Mcs-AdmPwd private-secret\n"))
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", query)
    finding = NormalizedFinding(source={}, host="192.0.2.20", technique="LAPS",
                                entity={"computer_name": "MEMBER1"})
    verdict = ldap_candidates.probes.LapsProbe().check(_ctx(), finding)
    assert seen == ["(sAMAccountName=MEMBER1$)"]
    assert verdict.viable and not verdict.unknown
    assert "private-secret" not in repr(verdict)


def test_constrained_delegation_candidate_binds_exact_cifs_spn(monkeypatch):
    ctx = SimpleNamespace(config=SimpleNamespace(
        dc_ip="192.0.2.10", username="delegate.user", has_credentials=lambda: True))
    transcript = ("[+] Response for object: CN=delegate.user,DC=lab\n"
                  "sAMAccountName delegate.user\n"
                  "msDS-AllowedToDelegateTo HTTP/member.lab.example\n"
                  "msDS-AllowedToDelegateTo CIFS/member.lab.example\n"
                  "userAccountControl 16777728\n")
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", lambda *_args:
                        RunResult(returncode=0, stdout=transcript))
    resolve = lambda host: ({"192.0.2.10"} if host in {
        "member.lab.example", "192.0.2.10"} else set())
    found = ldap_candidates.constrained_delegation_candidates(
        ctx, ["192.0.2.10"], resolve=resolve)
    assert found == [{"technique": "CONSTRAINED-DELEG-PT", "host": "member.lab.example",
                      "params": {"deleg_principal": "delegate.user",
                                 "target_spn": "CIFS/member.lab.example",
                                 "target_host": "member.lab.example"}}]


def test_rbcd_computer_candidate_binds_scoped_dns_host(monkeypatch):
    transcript = ("[+] Response for object: CN=MEMBER,DC=lab\n"
                  "sAMAccountName MEMBER$\n"
                  "dNSHostName member.lab.example\n"
                  "[+] Response for object: CN=OTHER,DC=lab\n"
                  "sAMAccountName OTHER$\n"
                  "dNSHostName other.lab.example\n")
    monkeypatch.setattr(ldap_candidates.probes, "_ldap_query", lambda *_args:
                        RunResult(returncode=0, stdout=transcript))
    resolve = lambda host: ({"192.0.2.10"} if host in {
        "member.lab.example", "192.0.2.10"} else {"192.0.2.20"})
    assert ldap_candidates.rbcd_computer_candidates(
        _ctx(), ["192.0.2.10"], resolve=resolve) == [{
            "technique": "RBCD", "host": "member.lab.example",
            "params": {"delegate_to": "member.lab.example",
                       "target_spn": "cifs/member.lab.example"}}]
