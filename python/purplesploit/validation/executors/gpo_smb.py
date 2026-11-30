"""Private-auth SMB directory and file operations for GPO cleanup."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from .base import ExecutorContext, RunResult


_PATH = re.compile(r"[A-Za-z0-9_.{}\\-]+\Z")
_HOST = re.compile(r"[A-Za-z0-9.-]+\Z")
_HASH = re.compile(r"(?i)(?:[0-9a-f]{32}:|:)?([0-9a-f]{32})\Z")
_MISSING = re.compile(
    r"NT_STATUS_(?:NO_SUCH_FILE|OBJECT_NAME_NOT_FOUND|OBJECT_PATH_NOT_FOUND)", re.I)


def smb_operation(ctx: ExecutorContext, host: str, share: str,
                  action: str, relative: str) -> RunResult:
    """Run one allowlisted smbclient command with a short-lived 0600 auth file."""
    if (not _HOST.fullmatch(host) or share not in {"SYSVOL", "C$"}
            or action not in {"ls", "mkdir", "del", "rmdir"}
            or not _PATH.fullmatch(relative) or ".." in relative.split("\\")):
        return RunResult(None, error="invalid_smb_operation")
    cfg = ctx.config
    if not cfg.username or any(c in cfg.username for c in "\r\n"):
        return RunResult(None, error="smb_identity_unavailable")
    secret = cfg.nt_hash or cfg.password
    if secret is None or any(c in secret for c in "\r\n"):
        return RunResult(None, error="smb_secret_unavailable")
    hash_match = _HASH.fullmatch(secret) if cfg.nt_hash else None
    if cfg.nt_hash and hash_match is None:
        return RunResult(None, error="invalid_smb_hash")
    try:
        with tempfile.TemporaryDirectory(prefix=".gpo-smb-", dir=ctx.output_dir) as root:
            auth = Path(root) / "auth"
            fd = os.open(auth, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(f"username={cfg.principal_base}\n"
                          f"domain={cfg.netbios}\n"
                          f"password={hash_match.group(1) if hash_match else secret}\n")
            argv = ["smbclient", f"//{host}/{share}", "-A", str(auth)]
            if hash_match:
                argv.append("--pw-nt-hash")
            argv += ["-c", f"{action} {relative}"]
            return ctx.runner.run(argv, timeout=cfg.tool_timeout_s,
                                  env=ctx.env or None)
    except OSError:
        return RunResult(None, error="smb_auth_file_unavailable")


def smb_state(ctx: ExecutorContext, host: str, share: str,
              relative: str) -> bool | None:
    """Return present/missing/unknown from a fresh directory listing."""
    result = smb_operation(ctx, host, share, "ls", relative)
    if result.returncode == 0 and not result.error and not result.timed_out:
        return True
    output = (result.stdout or "") + "\n" + (result.stderr or "")
    return False if _MISSING.search(output) else None
