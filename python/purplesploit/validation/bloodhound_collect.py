"""Bounded, DC-only BloodHound collection for the active autopwn identity."""
from __future__ import annotations

import tempfile
from pathlib import Path

from purplesploit.interop.bloodhound import import_bloodhound
from . import netresolve


def _dc_fqdn(cfg, runner, fence, timeout):
    """Resolve an IP-supplied DC through its fenced, read-only LDAP banner."""
    name = netresolve.dc_fqdn(cfg, runner, timeout)
    return name if name and fence.contains(name) else None


def collect_identity_graph(cfg, runner, fence, timeout):
    """Return a fresh graph, or None when this identity cannot collect.

    The collector's password/hash is runtime-only. Its files live in a private
    temporary directory and are removed immediately after import. Collection
    methods here query the pinned DC; computer-touching methods are excluded.
    """
    if not cfg.username or timeout <= 0:
        return None
    dc = cfg.kdc_host or cfg.dc_ip
    nameserver = cfg.dns_server or cfg.dc_ip
    if not all(fence.contains(host) for host in (dc, nameserver, cfg.dc_ip)):
        return None
    dc = _dc_fqdn(cfg, runner, fence, timeout)
    if not dc:
        return None
    auth = []
    if cfg.password:
        auth = ["-p", cfg.password]
    elif cfg.nt_hash:
        nt_hash = cfg.nt_hash if ":" in cfg.nt_hash else ":" + cfg.nt_hash
        auth = ["--hashes", nt_hash]
    elif cfg.aes_key:
        auth = ["-aesKey", cfg.aes_key]
    else:
        # credential_scope materializes a private KRB5CCNAME for ccache creds.
        import os
        if not cfg.use_kerberos_cache or not os.environ.get("KRB5CCNAME"):
            return None
        auth = ["-k", "-no-pass"]
    # Container adds OU/GPO objects and their ACLs through LDAP.  Without it,
    # BloodHound.py omits the GPO records entirely and policy-write discovery
    # cannot see a directly held ACE.
    argv = ["bloodhound-python", "-c", "ACL,Group,ObjectProps,Container", "--zip",
            "--disable-autogc", "-w", "1", "-d", cfg.domain,
            "-u", cfg.username, *auth, "-ns", nameserver, "-dc", dc,
            "-op", "collection"]
    cfg.output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".bh-", dir=cfg.output_dir) as directory:
        result = runner.run(argv, timeout=timeout, cwd=directory)
        if result.returncode != 0 or result.timed_out or result.error:
            return None
        archives = list(Path(directory).glob("collection*.zip"))
        if len(archives) != 1 or archives[0].stat().st_size > 128 * 1024 * 1024:
            return None
        return import_bloodhound(archives[0])
