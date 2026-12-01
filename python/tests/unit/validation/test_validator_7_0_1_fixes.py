"""7.0.1 validator fixes (01DEC2026) — three real purplesploit bugs found during
live GOAD validation (Validator A), each with a regression that goes RED on the
pre-fix code:

A1  rbcd._short_name did not strip a trailing '$'; callers append '$', so a
    delegate_to given as the sAMAccountName ('BRAAVOS$') became 'BRAAVOS$$' and
    impacket-rbcd reported "User not found in LDAP".
A2  RBCDExecutor used out_dir as the getST cwd but never created it; on a fresh
    --output the child chdir failed BEFORE exec -> empty stdout -> false
    getST_no_ticket.
A3  acl_common matched only 'GenericWrite'; dacledit renders a write-property
    grant (sufficient to write servicePrincipalName) as 'WriteProperties'/'Self'
    (mask 0x20), so TARGETED-KERBEROAST read a genuinely sufficient ACE as
    insufficient.
"""
from __future__ import annotations

from pathlib import Path

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.inputs import finding_from_inputs
from purplesploit.validation.findings import map_finding
from purplesploit.validation.executors import get_executor
from purplesploit.validation.executors.base import (
    ExecutorContext, CommandRunner, RunResult, AuthorizedLabProvider,
)
from purplesploit.validation.executors.rbcd import _short_name
from purplesploit.validation.executors.acl_common import (
    confirm_ace, _RE_ACE_GENERIC_ALL, _RE_ACE_GENERIC_WRITE, _RE_ACE_WRITE_PROPERTY,
)
from .test_t3_acl_common import _impacket_block

_OK = RunResult(0, stdout="x")


# --------------------------------------------------------------- A1: double-'$'
def test_short_name_strips_trailing_dollar():
    # The bug: "BRAAVOS$" -> "BRAAVOS$" (no dot to split) -> caller f"{x}$" -> "BRAAVOS$$".
    assert _short_name("BRAAVOS$") == "BRAAVOS"
    assert _short_name("braavos.essos.local") == "braavos"      # FQDN still short-labeled
    assert _short_name("FAKE01") == "FAKE01"                    # bare name untouched
    # the composed delegate-to is now a single '$' for every accepted spelling
    for spelling in ("BRAAVOS$", "braavos.essos.local", "BRAAVOS"):
        assert f"{_short_name(spelling)}$".count("$") == 1


# ----------------------------------------------------- A2: out_dir created first
class _RBCDReachRunner(CommandRunner):
    """Scripts RBCD's steps just far enough to reach the getST call, and records
    whether its cwd (out_dir) existed at that moment."""

    def __init__(self):
        self.getst_cwd_existed = None

    def run(self, argv, *, env=None, timeout=None, cwd=None, input_data=None):
        tool = Path(argv[0]).name
        if tool == "impacket-rbcd" and "read" in argv:
            return RunResult(0, stdout="Accounts allowed to act: (none)")
        if tool == "impacket-addcomputer" and "-delete" not in argv:
            return RunResult(0, stdout="Successfully added machine account FAKE01$")
        if tool == "impacket-rbcd" and "write" in argv:
            return RunResult(0, stdout="Delegation rights modified successfully")
        if tool == "impacket-getST":
            self.getst_cwd_existed = bool(cwd) and Path(cwd).is_dir()
            return RunResult(0, stdout="")        # no ticket: we only probe the cwd
        return RunResult(0, stdout="")


def test_rbcd_creates_output_dir_before_getST_cwd(tmp_path):
    fresh = tmp_path / "fresh" / "nested-run"     # does NOT exist yet
    assert not fresh.exists()
    runner = _RBCDReachRunner()
    cfg = ValidationConfig("essos.local", "192.168.56.12", username="operator",
                           password="pw", allow_destructive=True,
                           poll_interval_s=0, tool_timeout_s=1)
    ctx = ExecutorContext(cfg, runner, AuthorizedLabProvider(True), fresh)
    edge = get_executor("RBCD")
    overrides = {"new_computer": "FAKE01", "impersonate": "Administrator",
                 "target_spn": "cifs/victimhost.essos.local"}
    finding = finding_from_inputs(ctx, edge, "victimhost.essos.local", overrides)
    edge.run(ctx, finding, overrides)
    # RED on pre-fix code: out_dir was never mkdir-ed, so the getST cwd didn't exist.
    assert runner.getst_cwd_existed is True


# --------------------------------------- A3: WriteProperty confirms SPN-write ACE
_SPN_WRITE_RIGHTS = (_RE_ACE_GENERIC_ALL, _RE_ACE_GENERIC_WRITE, _RE_ACE_WRITE_PROPERTY)
_OLD_RIGHTS = (_RE_ACE_GENERIC_ALL, _RE_ACE_GENERIC_WRITE)


def test_write_property_grant_confirms_spn_write():
    # dacledit renders the viserys grant observed in-lab as this mask.
    text = _impacket_block("ACCESS_ALLOWED_ACE", "WriteProperties, Self (0x20028)", "operator")
    assert confirm_ace(_OK, text, "operator", _SPN_WRITE_RIGHTS) is True
    # RED proof: the pre-fix right-set mis-reads the SAME sufficient ACE as INSUFFICIENT.
    assert confirm_ace(_OK, text, "operator", _OLD_RIGHTS) is False


def test_write_property_regex_scope():
    assert _RE_ACE_WRITE_PROPERTY.search("WriteProperties")
    assert _RE_ACE_WRITE_PROPERTY.search("WriteProperty")
    assert _RE_ACE_WRITE_PROPERTY.search("Write-Property")
    # must NOT bleed into the other write rights (those stay their own markers)
    assert not _RE_ACE_WRITE_PROPERTY.search("WriteDacl")
    assert not _RE_ACE_WRITE_PROPERTY.search("WriteOwner")


def test_generic_all_and_write_dacl_confirmations_unchanged():
    # A3 must not widen GENERIC-ALL / WRITE-DACL: a bare WriteProperty ACE is NOT
    # GenericAll, so GenericAll-only confirmation still reads it as insufficient.
    text = _impacket_block("ACCESS_ALLOWED_ACE", "WriteProperties (0x20)", "operator")
    assert confirm_ace(_OK, text, "operator", (_RE_ACE_GENERIC_ALL,)) is False


# ----------------------------- B1: NFS local privilege limit != "unreachable"
def test_nfs_reserved_port_privilege_is_not_reported_as_unreachable(tmp_path):
    # The NFS reader needs a reserved source port <1024; a non-root operator hits
    # PermissionError. That is a LOCAL privilege condition, not the host being
    # unreachable -- it must not be collapsed to the "unreachable" target verdict.
    cfg = ValidationConfig("corp.example.local", "192.0.2.11", username="operator",
                           password="pw", share_protocol="nfs")
    ctx = ExecutorContext(cfg, runner=None, authorizer=AuthorizedLabProvider(True),
                          output_dir=tmp_path)

    def factory(c, host, timeout):
        raise PermissionError("nfs_reserved_rpc_port_unavailable")
    ctx.share_reader_factory = factory

    finding = map_finding({"finding_id": "SH", "host": "192.0.2.50", "category": "smb",
                           "severity": "info", "line": "nfs shares on 192.0.2.50"})
    r = get_executor("SHARE-LOOT").run(ctx, finding, None)
    tf = r["terminal_fact"]
    outcomes = [p["outcome"] for p in tf["per_share"]]
    assert "privilege_required" in outcomes       # RED on pre-fix: this was "unreachable"
    assert "unreachable" not in outcomes
    assert tf["coverage"]["shares_privilege_required"] == 1
    assert r["complete"] is False                 # a privilege-blocked read is never complete
