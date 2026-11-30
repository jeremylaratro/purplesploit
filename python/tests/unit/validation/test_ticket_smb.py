"""Ticket-backed SMB access must prove a login, including split DNS hosts."""
from pathlib import Path
from types import SimpleNamespace

from purplesploit.validation.config import ValidationConfig
from purplesploit.validation.executors._ticket_smb import ticket_smb_access
from purplesploit.validation.executors.base import RunResult


class Runner:
    def __init__(self, replies):
        self.replies = replies
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return self.replies[argv[0]]


def prove(tmp_path, replies, dns_server="192.0.2.10"):
    cfg = ValidationConfig(domain="example.test", dc_ip="192.0.2.10",
                           dns_server=dns_server)
    runner = Runner(replies)
    ctx = SimpleNamespace(config=cfg, runner=runner)
    steps = []
    result = ticket_smb_access(ctx, "ca.example.test", "Administrator",
                               str(tmp_path / "ticket.ccache"), tmp_path,
                               lambda name, argv, response, ok, note="":
                               steps.append((name, ok, note)))
    return result, runner.calls, steps


def test_split_dns_uses_fqdn_ticket_with_ip_transport(tmp_path):
    result, calls, steps = prove(tmp_path, {
        "nxc": RunResult(0, stdout=""),
        "dig": RunResult(0, stdout="ca.example.test.\n192.0.2.25\n"),
        "impacket-smbclient": RunResult(0, stdout=(
            "# shares\n Share Name                Type            Comment\n"
            "----------------------------------------------------------------------\nIPC$   IPC\n")),
    })
    assert result[:2] == (True, "shares")
    smb_argv, smb_kwargs = calls[-1]
    assert smb_argv[smb_argv.index("-target-ip") + 1] == "192.0.2.25"
    assert smb_argv[-1] == "example.test/Administrator@ca.example.test"
    assert smb_kwargs["env"]["KRB5CCNAME"].endswith("ticket.ccache")
    assert [step[0] for step in steps] == [
        "resolve_ticket_target", "impacket_smb_access"]
    assert not (tmp_path / "ticket-smb-access.commands").exists()


def test_fallback_does_not_accept_exit_zero_or_echoed_command(tmp_path):
    result, _, steps = prove(tmp_path, {
        "nxc": RunResult(0, stdout=""),
        "dig": RunResult(0, stdout="192.0.2.25\n"),
        "impacket-smbclient": RunResult(0, stdout="# shares\nERROR_ACCESS_DENIED\n"),
    })
    assert result[0] is False
    assert ("impacket_smb_access", False) in [step[:2] for step in steps]


def test_no_explicit_dns_server_tries_system_resolver_fallback(tmp_path):
    result, calls, _ = prove(tmp_path, {
        "nxc": RunResult(0, stdout=""),
        "impacket-smbclient": RunResult(0, stdout="ERROR_ACCESS_DENIED"),
    },
                             dns_server=None)
    assert result[0] is False
    assert len(calls) == 2
    assert "-target-ip" not in calls[-1][0]


def test_no_explicit_dns_server_accepts_real_service_ticket_share_listing(tmp_path):
    result, calls, steps = prove(tmp_path, {
        "nxc": RunResult(0, stdout="SMB host [-] KDC_ERR_PREAUTH_FAILED"),
        "impacket-smbclient": RunResult(0, stdout=(
            "# shares\n Share Name                Type            Comment\n"
            "IPC$                      IPC (SPECIAL)\n")),
    }, dns_server=None)
    assert result[:2] == (True, "shares")
    assert [step[0] for step in steps] == ["impacket_smb_access"]


def test_dns_must_return_ipv4_address(tmp_path):
    result, calls, _ = prove(tmp_path, {
        "nxc": RunResult(0, stdout=""),
        "dig": RunResult(0, stdout="ca.example.test.\n"),
    })
    assert result[0] is False
    assert [call[0][0] for call in calls] == ["nxc", "dig"]
