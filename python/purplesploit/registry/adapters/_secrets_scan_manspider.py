"""Optional SMB acquisition via the MANSPIDER console script, at arm's length.

Never import the AGPL package. Only an argv-list subprocess (the injected
CommandRunner, or SubprocessRunner) talks to it. Its unstructured output is NOT
a protocol: even exit zero can mean failure. Evidence is a fresh downloaded
file tree scanned by SecretsScanProvider._run_local, using the existing rules.
``complete`` describes that loot scan, not coverage of every remote SMB share.

MANSPIDER logs its full credential-bearing command under HOME/.manspider.
HOME, cwd, and downloads therefore live beneath a fresh 0700 directory owned
by the registry, under Runtime.output_dir. Logs are separate from scan input.
These private artifacts persist for operator access through JobResult.private;
only an independent opaque loot reference may reach the public envelope.
"""
from __future__ import annotations

import ipaddress
import secrets
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from ._secrets_scan_common import ScanSession
from ..spec import ProviderError, make_job_result, provider_guard
from ...validation.executors import loot_rules
from ...validation.executors.base import SubprocessRunner


def _auth_error(cred: dict, dc_ip) -> str | None:
    if not cred.get("username") or not (cred.get("password") or cred.get("nt_hash")):
        return "missing_manspider_auth"
    # No shell is involved. Refuse option-looking or NUL/control-bearing auth
    # values as well, so argparse cannot reinterpret a value as another flag.
    for name in ("password", "nt_hash", "domain"):
        value = cred.get(name)
        if value is not None and (not isinstance(value, str) or len(value) > 4096
                                  or value.startswith("-")
                                  or any(ord(c) < 32 or ord(c) == 127 for c in value)):
            return "invalid_manspider_auth"
    if dc_ip is not None:
        try:
            if not isinstance(dc_ip, str) or "%" in dc_ip:
                return "invalid_dc_ip"
            ipaddress.ip_address(dc_ip)
        except ValueError:
            return "invalid_dc_ip"
    return None


def _private_dirs(output_dir) -> tuple[Path, Path, Path]:
    # No fallback to the operator's HOME, the submitted root, or system temp.
    if output_dir is None:
        raise ValueError("registry output directory required")
    base = Path(output_dir).absolute()
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base.is_symlink():
        raise ValueError("registry output directory cannot be a symlink")
    run_dir = Path(tempfile.mkdtemp(prefix=".manspider-secrets-scan-", dir=base))
    home, loot = run_dir / "home", run_dir / "loot"
    home.mkdir(mode=0o700)
    loot.mkdir(mode=0o700)
    return run_dir, home, loot


def _result(provider, session: ScanSession, status: str, *, code=None,
            private=None, done=None):
    """Construct the public projection from code-owned fields only.

    Neither the command result nor any path/host/auth value is an input to
    this projection. Never merge tool output or the local scanner's envelope.
    """
    public = {"capability_id": provider.id, "transport": "manspider", "status": status,
              **session.public_summary()}
    if code:
        public["error_code"] = code
    if private and private.get("loot_ref"):
        public["loot_ref"] = private["loot_ref"]
    if done is not None:
        public.update(entries=done.get("entries"), partial=status != "complete",
                      unscanned=int(done.get("unscanned") or 0))
    return make_job_result(provider.id, "technique", status, public=public, private=private)


def run(provider, host: str, cred: dict, values: dict, runner,
        session: ScanSession, output_dir):
    """Acquire into an isolated tree, then reuse the existing local-path scan.

    The dispatcher has already applied the shared SINGLE-host/username
    validator and authorization gate, before allocating or building anything.
    """
    bad = _auth_error(cred, values.get("dc_ip"))
    if bad:
        return _result(provider, session, "inconclusive", code=bad)
    private = {}
    try:
        with provider_guard("manspider_isolation_error"):
            run_dir, home, loot = _private_dirs(output_dir)
            private.update(loot_ref="loot:" + secrets.token_hex(16),
                           loot_dir=str(loot), home_dir=str(home))
    except ProviderError as exc:
        private["diagnostic_id"] = exc.diagnostic_id
        return _result(provider, session, "inconclusive", code=exc.code, private=private)

    bounds = session.bounds
    try:
        threads = max(1, min(int(values.get("threads", 4)), 16))
    except (TypeError, ValueError):
        threads = 4
    argv = ["manspider", host, "-u", cred["username"]]
    if cred.get("domain"):
        argv += ["-d", cred["domain"]]
    argv += (["-H", cred["nt_hash"]] if cred.get("nt_hash") else ["-p", cred["password"]])
    if values.get("dc_ip") is not None:
        argv += ["-dc-ip", values["dc_ip"]]
    # Acquisition prefilter comes from the SAME filename rules the local scan
    # uses. There is no second detector, no -n (downloads must be enabled).
    patterns = loot_rules.fetch_filename_patterns() + loot_rules.presence_filename_patterns()
    argv += ["-l", str(loot), "-s", str(bounds.max_file_bytes), "-m", str(bounds.max_depth),
             "-t", str(threads), "-f", "(?i)(?:" + "|".join(patterns) + ")"]
    started = time.monotonic()
    try:
        with provider_guard("manspider_transport_error"):
            try:
                result = (runner if runner is not None else SubprocessRunner()).run(
                    argv, env={"HOME": str(home)}, cwd=str(run_dir), timeout=bounds.deadline_s)
            except FileNotFoundError:
                raise ProviderError("manspider_unavailable") from None
            # Never read/copy stdout, stderr, logs, or a displayed argv.
            missing = bool(getattr(result, "missing_tool", None))
            timed_out = bool(getattr(result, "timed_out", False))
            failed = bool(getattr(result, "error", None)) or getattr(result, "returncode", None) != 0
    except ProviderError as exc:
        private["diagnostic_id"] = exc.diagnostic_id
        return _result(provider, session, "inconclusive", code=exc.code, private=private)
    if missing:
        return _result(provider, session, "inconclusive", code="manspider_unavailable",
                       private=private)

    elapsed = time.monotonic() - started
    timed_out = timed_out or elapsed >= bounds.deadline_s
    session.bounds = replace(bounds, deadline_s=max(1, int(bounds.deadline_s - elapsed)))
    try:
        with provider_guard("manspider_scan_error"):
            scanned = provider._run_local(str(loot), session)
            # The wrapped local job is internal. Transfer its private products
            # to this job rather than leaving an unreachable private-store entry.
            private.update(scanned.private or {})
            scanned.release_private()
    except ProviderError as exc:
        private.update(diagnostic_id=exc.diagnostic_id, detail=session.private_detail())
        return _result(provider, session, "inconclusive", code=exc.code, private=private)
    private["detail"] = session.private_detail()
    if scanned.status == "inconclusive":
        return _result(provider, session, "inconclusive", code="manspider_scan_error",
                       private=private)
    code = "manspider_timeout" if timed_out else "manspider_failed" if failed else None
    if not session.files_scanned:
        return _result(provider, session, "inconclusive", code=code or "manspider_no_loot",
                       private=private)
    status = "incomplete" if code or scanned.status != "complete" else "complete"
    return _result(provider, session, status, code=code, private=private, done=scanned.public)
