"""Construct bloodyAD authentication arguments for validation executors."""
from __future__ import annotations


def auth_argv(cfg, dc: str) -> list[str]:
    """bloodyAD takes the DC at -H/--host and an LM:NT hash at -p.

    An NT-only value needs an empty LM component. Keep the secret in the
    password argument so the shared argv redactor masks it in public receipts.
    """
    argv = ["bloodyAD", "-d", cfg.domain, "-u", cfg.username or ""]
    if cfg.nt_hash:
        ntlm = cfg.nt_hash if ":" in cfg.nt_hash else ":" + cfg.nt_hash
        argv += ["-p", ntlm]
    elif cfg.password is not None:
        argv += ["-p", cfg.password]
    return argv + ["--host", dc]
