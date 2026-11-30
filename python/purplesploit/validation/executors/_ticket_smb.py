"""Prove SMB access with a Kerberos service ticket, including split DNS setups."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .. import netresolve


_NXC_AUTH = re.compile(r"\bSMB\b.*\[\+\]", re.I)
_NXC_PWNED = re.compile(r"\(Pwn3d!\)", re.I)
_SHARES_HEADER = re.compile(r"^\s*Share Name\s+Type\s+Comment\s*$", re.I | re.M)
_IPC_SHARE = re.compile(r"^IPC\$\s+IPC\b", re.I | re.M)


def ticket_smb_access(ctx, target: str, impersonate: str, ticket: str,
                      out_dir: Path, record):
    """Return ``(proved, method, diagnostic)``; never trust a tool exit alone.

    NetExec 1.5.1 can return zero with no output when its DNS option resolves a
    host but the system resolver cannot connect to its Kerberos hostname. The
    Impacket fallback consumes the service ticket directly. An explicit DNS
    server supplies a proved transport IP; otherwise the system resolver is
    used while the ticket's SPN hostname stays intact.
    """
    cfg = ctx.config
    nxc_argv = ["nxc", "smb", target, "-k", "--use-kcache",
                *netresolve.nxc_kerberos_flags(cfg)]
    nxc_result = ctx.runner.run(nxc_argv, timeout=cfg.tool_timeout_s,
                                env={"KRB5CCNAME": ticket}, cwd=str(out_dir))
    output = (nxc_result.stdout or "") + "\n" + (nxc_result.stderr or "")
    pwned = bool(_NXC_PWNED.search(nxc_result.stdout or ""))
    nxc_ok = (not nxc_result.error and not nxc_result.timed_out
              and nxc_result.returncode == 0
              and (pwned or bool(_NXC_AUTH.search(nxc_result.stdout or ""))))
    if nxc_ok:
        record("nxc_access", nxc_argv, nxc_result, True,
               note="pwn3d" if pwned else "auth")
        return True, "pwn3d" if pwned else "auth", output

    target_ip = []
    if cfg.dns_server:
        lookup = ["dig", "+short", "+time=2", "+tries=1", f"@{cfg.dns_server}",
                  target, "A"]
        dns = ctx.runner.run(lookup, timeout=min(cfg.tool_timeout_s, 10))
        addresses = []
        if dns.returncode == 0 and not dns.error and not dns.timed_out:
            for line in (dns.stdout or "").splitlines():
                try:
                    address = ipaddress.ip_address(line.strip())
                except ValueError:
                    continue
                if address.version == 4:
                    addresses.append(str(address))
        address = addresses[0] if addresses else None
        record("resolve_ticket_target", lookup, dns, address is not None)
        if not address:
            record("nxc_access", nxc_argv, nxc_result, False)
            return False, "", output + "\n" + (dns.stdout or "") + (dns.stderr or "")
        target_ip = ["-target-ip", address]

    commands = out_dir / "ticket-smb-access.commands"
    argv = ["impacket-smbclient", "-k", "-no-pass", "-dc-ip",
            cfg.dc_ip, *target_ip,
            "-inputfile", str(commands),
            f"{cfg.domain}/{impersonate}@{target}"]
    try:
        commands.write_text("shares\n", encoding="ascii")
        commands.chmod(0o600)
        result = ctx.runner.run(argv, timeout=cfg.tool_timeout_s,
                                env={"KRB5CCNAME": ticket}, cwd=str(out_dir))
    finally:
        commands.unlink(missing_ok=True)
    output += "\n" + (result.stdout or "") + "\n" + (result.stderr or "")
    proved = (result.returncode == 0 and not result.error and not result.timed_out
              and bool(_SHARES_HEADER.search(result.stdout or ""))
              and bool(_IPC_SHARE.search(result.stdout or ""))
              and "ERROR_" not in (result.stdout or ""))
    record("impacket_smb_access", argv, result, proved,
           note="shares" if proved else "")
    if not proved:
        record("nxc_access", nxc_argv, nxc_result, False)
    return proved, "shares" if proved else "", output
