"""Read and restore the exact absent RBCD baseline for LDAP relay mode.

The relay may append an ACE to the coerced computer's RBCD attribute. We only
start from a positively observed absent attribute; a populated or unreadable
baseline stops before a listener starts. The rollback deletes that attribute
and confirms its absence through a fresh LDAP read. All command output stays
private to the executor; public receipts get only boolean step results.
"""
from __future__ import annotations

import json
from dataclasses import replace


ATTRIBUTE = "msDS-AllowedToActOnBehalfOfOtherIdentity"


def _auth(cfg) -> list[str] | None:
    if not cfg.username:
        return None
    argv = ["bloodyAD", "--json", "-d", cfg.domain, "-u", cfg.username]
    if cfg.nt_hash:
        value = cfg.nt_hash if ":" in cfg.nt_hash else ":" + cfg.nt_hash
        argv += ["-p", value]
    elif cfg.password is not None:
        argv += ["-p", cfg.password]
    else:
        return None
    return argv + ["--host", cfg.dc_ip]


def read_absent(ctx, account: str) -> bool | None:
    """True means absent, False means present, None means unreadable."""
    auth = _auth(ctx.config)
    if auth is None:
        return None
    argv = auth + ["get", "object", account, "--attr", ATTRIBUTE, "--raw"]
    result = ctx.runner.run(argv, timeout=ctx.config.tool_timeout_s)
    if result.returncode != 0 or result.error or result.timed_out:
        return None
    try:
        rows = json.loads(result.stdout or "")
    except (ValueError, TypeError):
        return None
    if (not isinstance(rows, list) or len(rows) != 1
            or not isinstance(rows[0], dict)
            or not isinstance(rows[0].get("distinguishedName"), str)):
        return None
    return all(key.casefold() != ATTRIBUTE.casefold() for key in rows[0])


def restore_absent(ctx, account: str) -> dict:
    """Restore an absent baseline and independently read back its absence."""
    method = "delete coerced-account RBCD attribute and verify raw LDAP absence"
    if ctx.authorizer.authorize("rollback", {"delegate_to": account}) == "denied":
        return {"performed": False, "verified": False, "method": method}
    cfg = ctx.config
    if cfg.cleanup_username:
        cfg = replace(cfg, username=cfg.cleanup_username,
                      password=cfg.cleanup_password, nt_hash=cfg.cleanup_nt_hash,
                      aes_key=cfg.cleanup_aes_key)
    cleanup_ctx = replace(ctx, config=cfg)
    before = read_absent(cleanup_ctx, account)
    if before is None:
        return {"performed": True, "verified": False, "method": method}
    if before is False:
        auth = _auth(cfg)
        if auth is None:
            return {"performed": True, "verified": False, "method": method}
        argv = auth + ["set", "object", account, ATTRIBUTE, "--raw"]
        result = ctx.runner.run(argv, timeout=cfg.tool_timeout_s)
        if result.returncode != 0 or result.error or result.timed_out:
            return {"performed": True, "verified": False, "method": method}
    return {"performed": True, "verified": read_absent(cleanup_ctx, account) is True,
            "method": method}
