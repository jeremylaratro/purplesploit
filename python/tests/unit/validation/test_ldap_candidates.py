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
