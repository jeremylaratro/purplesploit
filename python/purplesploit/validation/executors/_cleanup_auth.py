"""Select an optional, domain-bound identity for Impacket rollback only."""
from __future__ import annotations


def impacket_cleanup_auth(cfg, fallback_target: str,
                          fallback_flags: list[str], errors: list[str]):
    if not cfg.cleanup_username:
        return fallback_target, fallback_flags
    if (not cfg.cleanup_domain or cfg.cleanup_domain.casefold() != cfg.domain.casefold()
            or not any((cfg.cleanup_password, cfg.cleanup_nt_hash, cfg.cleanup_aes_key))):
        errors.append("cleanup_credential_scope_invalid")
        return fallback_target, fallback_flags
    target = f"{cfg.cleanup_domain}/{cfg.cleanup_username}"
    flags = []
    if cfg.cleanup_nt_hash:
        flags = ["-hashes", (cfg.cleanup_nt_hash if ":" in cfg.cleanup_nt_hash
                             else ":" + cfg.cleanup_nt_hash)]
    elif cfg.cleanup_aes_key:
        flags = ["-aesKey", cfg.cleanup_aes_key]
    else:
        target += f":{cfg.cleanup_password}"
    return target, flags
