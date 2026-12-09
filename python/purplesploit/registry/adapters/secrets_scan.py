"""SECRETS-SCAN -- one secret-safe redaction/detection layer over bounded
file-access transports (mounted/local path, winrm, ssh, manspider).

Every transport fetches candidate ``(path, bytes)`` pairs through its own
bounded reader, then feeds them through the EXACT SAME
:mod:`purplesploit.validation.executors.loot_rules` pack via
:class:`purplesploit.registry.adapters._secrets_scan_common.ScanSession` (#1):

* ``local_path`` reuses SHARE-LOOT's descriptor-anchored
  :class:`purplesploit.validation.executors.mount_reader._ContainedDir` --
  mnt_id-pinned, ``O_NOFOLLOW``/``O_PATH``, so a hostile/attacker-controlled
  tree cannot symlink- or ``..``-escape the scan root.
* ``winrm`` reuses :mod:`purplesploit.validation.executors.onhost_search`'s
  bounded PowerShell reader (``_search_command`` / ``_parse_output``) -- same
  nonce-framed wire format, same remote bounds, same traversal -- and swaps in
  a rule-pack-driven name prefilter (the ``prefilter=`` hook) so what is shipped
  is exactly what the local transport would fetch.
* ``ssh`` (NEW) ships a bounded bash wrapper over ``nxc ssh``
  (:mod:`purplesploit.registry.adapters._secrets_scan_ssh`), mirroring the
  base64-shipped / nonce-framed / remote-bounded pattern in
  :mod:`purplesploit.registry.adapters.aranum`.

* ``manspider`` invokes the optional external CLI in a private HOME, then feeds
  its downloaded loot through the existing ``local_path`` scanner. No MANSPIDER
  package code is imported; its output and command-line logs are never public.

Hardening common to the remote transports (round-1 review of PR #341): every
``nxc`` run gets a private per-run ``NXC_PATH`` (the framed records are
reversible base64 of file contents and must not reach the operator's persistent
nxc log); ``root`` / host / username are validated BEFORE any command is built;
and an unreadable root, a traversal error, a deadline hit, or any candidate left
unscanned is reported as ``inconclusive`` / ``incomplete`` -- never ``complete``.

PUBLIC/PRIVATE boundary: a match becomes a PRIVATE :class:`SecretReveal` (held
only in ``ScanSession.reveals``, reachable via ``JobResult.private``) plus a
CODED public finding -- rule-class (``category``), an OPAQUE ``loc:`` id, and
an aggregate count. The matched VALUE, any raw path, and the whole decoded
record stay private (``ScanSession.public_summary()`` is the only thing that
reaches the envelope). Every provider/runtime call goes through
``provider_guard``; an unreachable target folds to a coded ``inconclusive``,
never a crash or a false ``complete``.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import time
from contextlib import ExitStack
from dataclasses import replace
from typing import Any, Optional

from . import _secrets_scan_manspider as manspider_transport
from . import _secrets_scan_ssh as ssh_transport
from ._secrets_scan_common import (ScanBounds, ScanSession, isolated_nxc_env,
                                   relative_path)
from ..schema import CanonicalParamSpec, SOURCE_VALIDATION
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, make_job_result, provider_guard,
                    ProviderError, InputValidationError)
from ...validation.executors import loot_rules, onhost_search
from ...validation.executors import mount_reader

_TRANSPORTS: tuple[str, ...] = ("local_path", "winrm", "ssh", "manspider")
_DEFAULTS = ScanBounds()

# A remote host/username is passed to nxc as a bare argv word: a leading "-"
# would be read as an nxc option, and whitespace/control characters have no
# business in either. ONE SECRETS-SCAN target is ONE host (a caller wanting many
# drives many runs): nxc itself EXPANDS ``192.0.2.1-2`` / ``192.0.2.1-192.0.2.9``
# / ``10.0.0.0/24`` (and a comma list) into many hosts that would share ONE
# command, ONE nonce and one merged result -- a later host could then mask an
# earlier host's failure. So the host must be a single IP literal or a single
# DNS name (see :func:`_is_single_host`); nothing nxc can read as a range.
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_ZONE_OK = re.compile(r"[A-Za-z0-9_.-]{1,32}")
_NXC_RANGE_PREFIX = re.compile(r"[0-9.]+-")
_USER_BAD = re.compile(r"[\x00-\x1f\x7f]")

# Rule-pack-driven PowerShell prefilter for the winrm transport, substituted for
# onhost_search's extension list (``_search_command(prefilter=...)``). It decides
# fetch / presence-only / skip from the SAME loot_rules patterns the local
# transport applies (they arrive in the JSON settings: ``fetch`` / ``pres`` /
# ``bin``), scored on the ROOT-RELATIVE lower-cased path. A presence-only file
# (keepass/pkcs12, or an obvious-binary name a fetch rule matched -- the local
# transport reports those by NAME too) is announced with an empty-data F record
# and never read.
# Runs inside onhost_search's per-file loop, before ``$files++``.
_PS_PREFILTER = r"""      $rt=[string]$c.root; $rel=$path
      if($rel.StartsWith($rt,[StringComparison]::OrdinalIgnoreCase)) {$rel=$rel.Substring($rt.Length).TrimStart([char]92,[char]47)}
      $low=$rel.ToLowerInvariant(); $want=$false; $pres=$false
      foreach($rx in $c.fetch) {if([regex]::IsMatch($low,[string]$rx)) {$want=$true; break}}
      if($want -and [regex]::IsMatch($low,[string]$c.bin)) {$want=$false; $pres=$true}
      if(-not $want) {
        if(-not $pres) {foreach($rx in $c.pres) {if([regex]::IsMatch($low,[string]$rx)) {$pres=$true; break}}}
        if($pres) {Write-Output ($c.nonce+'|F|'+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($path))+'|')}
        continue
      }"""


def _winrm_rule_settings() -> dict:
    """The loot_rules patterns the PowerShell prefilter reads (Python ``re`` and
    .NET regex agree on every construct the rule pack uses)."""
    return {"fetch": loot_rules.fetch_filename_patterns(),
            "pres": loot_rules.presence_filename_patterns(),
            "bin": loot_rules.binary_ext_pattern()}


def _count_f_records(stdout: str, nonce: str) -> int:
    """How many well-formed ``F`` records the remote emitted (the denominator for
    'how many did the local parser refuse')."""
    n = 0
    marker = nonce + "|"
    for line in (stdout or "").splitlines():
        if marker not in line:
            continue
        parts = line.split(marker, 1)[1].strip().split("|")
        if len(parts) == 3 and parts[0] == "F":
            n += 1
    return n


def _is_single_host(host: str) -> bool:
    """True only for ONE host: an IPv4 dotted quad, an IPv6 literal (optional
    ``%zone``), or a DNS name. Ranges (``a-b``), CIDR (``/``), comma/space lists,
    brackets, and any numeric-looking name nxc would parse as an address range are
    rejected."""
    if not host or len(host) > 255 or host.startswith("-"):
        return False
    base, pct, zone = host.partition("%")
    if pct and not _ZONE_OK.fullmatch(zone):
        return False
    try:
        addr = ipaddress.ip_address(base)
    except ValueError:
        addr = None
    if addr is not None:
        return not pct or addr.version == 6
    if pct:
        return False
    name = host[:-1] if host.endswith(".") else host
    labels = name.split(".")
    if not name or len(name) > 253 or not all(_DNS_LABEL.fullmatch(lab) for lab in labels):
        return False
    # "192.0.2.1-2", "10.0.0.1-10.0.0.9", "1.2.3", "12345": nothing alphabetic in
    # the last label, or nxc's "<ip-or-int>-<...>" range syntax at the front.
    return any(ch.isalpha() for ch in labels[-1]) and not _NXC_RANGE_PREFIX.match(name)


def _target_error(host, username) -> Optional[str]:
    """Coded reason when the remote host / username cannot safely be an argv word."""
    if not isinstance(host, str) or not _is_single_host(host):
        return "invalid_target_host"
    if username is not None and (not isinstance(username, str) or not username
                                 or username.startswith("-") or len(username) > 256
                                 or _USER_BAD.search(username)):
        return "invalid_username"
    return None


def _schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="transport", kind="str", required=True,
                           choices=_TRANSPORTS,
                           description="Bounded reader to use (one shared detection pass).",
                           rationale="SAME loot_rules pack scores every transport identically.",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="target_host", kind="target_host", required=False,
                           description="Single remote host (winrm/ssh/manspider).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="root", kind="path", required=False,
                           description="Required except for manspider: local path, absolute POSIX "
                                       "path for ssh, Windows drive path for winrm.",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="Remote auth username (winrm/ssh/manspider).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="Remote auth password (winrm/ssh/manspider).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="nt_hash", kind="str", required=False, secret=True,
                           description="Remote auth NT hash (winrm/ssh/manspider).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="domain", kind="str", required=False,
                           description="Auth domain (winrm/manspider).", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="dc_ip", kind="ip", required=False,
                           description="Domain controller IP (manspider).", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="threads", kind="int", required=False, default=4,
                           description="MANSPIDER threads (clamped to 1..16).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="max_depth", kind="int", required=False,
                           default=_DEFAULTS.max_depth,
                           description="Maximum directory depth.", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="max_entries", kind="int", required=False,
                           default=_DEFAULTS.max_entries,
                           description="Maximum directory entries traversed.", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="max_files", kind="int", required=False,
                           default=_DEFAULTS.max_files,
                           description="Maximum candidate files fetched.", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="max_file_bytes", kind="int", required=False,
                           default=_DEFAULTS.max_file_bytes,
                           description="Maximum bytes read per file.", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="max_total_bytes", kind="int", required=False,
                           default=_DEFAULTS.max_total_bytes,
                           description="Maximum total bytes fetched.", source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="deadline_s", kind="int", required=False,
                           default=_DEFAULTS.deadline_s,
                           description="Whole-scan deadline in seconds.", source=SOURCE_VALIDATION),
    ]


class SecretsScanProvider(CapabilityProvider):
    """Secret-safe scan over local path / winrm / ssh / optional manspider."""

    @property
    def id(self) -> str:
        return "validation/SECRETS-SCAN"

    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id, name="SECRETS-SCAN", category="loot",
            surface_kind="technique", execution_mode="sync",
            description="Bounded secret/credential scan over a shared loot_rules "
                       "pack across local-path/winrm/ssh/manspider transports.",
            cred_requirements=("username", "credential"),
            coarse_params=(),
            metadata={
                # This capability can perform WinRM/SSH execution. Its scan
                # intent is read-only, but its operational posture is therefore
                # destructive and must have exactly one broker posture.
                "read_only": False,
                "mutating": False,
                "destructive": True,
                "transports": list(_TRANSPORTS),
                "rule_classes": loot_rules.all_categories(),
            },
        )

    def prepare(self, runtime: Runtime, target_or_finding: Any = None,
                credential_ref: Any = None) -> PreparedCapability:
        spec = self.describe()
        tgt = target_or_finding if isinstance(target_or_finding, dict) else {}
        host = (tgt.get("target_host") or tgt.get("host") or tgt.get("ip") or
                (target_or_finding if isinstance(target_or_finding, str) else None))
        cred = credential_ref if isinstance(credential_ref, dict) else {}
        prebound = {
            "transport": tgt.get("transport"),
            "target_host": host,
            "root": tgt.get("root"),
            "username": cred.get("username"),
            "password": cred.get("password"),              # SECRET -> private only
            "nt_hash": cred.get("nt_hash") or cred.get("hash"),  # SECRET -> private only
            "domain": cred.get("domain"),
            "dc_ip": cred.get("dc_ip") or tgt.get("dc_ip"),
        }
        prebound = {k: v for k, v in prebound.items() if v is not None}
        bound = []
        for p in _schema():
            pre = prebound.get(p.name)
            public_default = None if p.secret else (pre if pre is not None else p.default)
            bound.append(replace(p, default=public_default, resolved=pre is not None))

        runner = runtime.command_runner
        authorizer = runtime.authorizer
        output_dir = getattr(runtime, "output_dir", None)

        def execute(provided: dict) -> JobResult:
            values = {p.name: (prebound.get(p.name) if prebound.get(p.name) is not None
                               else p.default) for p in bound}
            values.update(provided)
            if (str(values.get("transport") or "").strip().lower() != "manspider"
                    and not values.get("root")):
                raise InputValidationError("root: a value is required")
            return self._run(values, runner, authorizer, output_dir=output_dir)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    # ------------------------------------------------------------------ dispatch
    def _run(self, values: dict, runner, authorizer, output_dir=None) -> JobResult:
        transport = str(values.get("transport") or "").strip().lower()
        host = values.get("target_host")
        root = values.get("root")

        if transport not in _TRANSPORTS:
            return self._inconclusive(transport or "unknown", host, "unsupported_transport")
        if transport != "manspider" and not root:
            return self._inconclusive(transport, host, "no_root")

        # Validate EVERY operator-supplied word that will reach a command line
        # BEFORE anything is built, gated or run. Fixed-constant codes only: the
        # offending value is never echoed.
        bad = self._input_error(transport, host, root, values.get("username"))
        if bad is not None:
            return self._inconclusive(transport, host, "invalid_root"
                                      if bad[0] == "root" else bad[1],
                                      private={"reason": bad[1]})

        # Optional gate (fail-closed on denial). The broker owns the full gate
        # chain elsewhere; the adapter honors an injected authorizer when present.
        if authorizer is not None:
            try:
                with provider_guard("authorizer_error"):
                    verdict = authorizer.authorize(
                        "secrets_scan", {"transport": transport, "target_host": host})
            except ProviderError as exc:
                return self._inconclusive(transport, host, exc.code,
                                          private={"diagnostic_id": exc.diagnostic_id})
            if verdict == "denied":
                return make_job_result(
                    self.id, "technique", "incomplete",
                    public={"capability_id": self.id, "status": "incomplete",
                            "transport": transport,
                            **({"target_host": host} if transport != "manspider" else {}),
                            "error_code": "gate_denied"})

        bounds = ScanBounds.clamp(values)
        session = ScanSession(bounds=bounds)
        cred = {k: values.get(k) for k in ("username", "password", "nt_hash", "domain")}

        if transport == "local_path":
            return self._run_local(root, session)
        if transport == "winrm":
            return self._run_winrm(host, root, cred, runner, session, output_dir)
        if transport == "manspider":
            return manspider_transport.run(self, host, cred, values, runner, session, output_dir)
        return self._run_ssh(host, root, cred, runner, session, output_dir)

    @staticmethod
    def _input_error(transport: str, host, root, username) -> Optional[tuple[str, str]]:
        """``(kind, reason)`` for an unacceptable operator input, else ``None``.
        ``kind == "root"`` surfaces as ``invalid_root``; otherwise the reason IS
        the public code (``invalid_target_host`` / ``invalid_username``)."""
        if transport == "local_path":
            return None                      # opened descriptor-anchored by _ContainedDir
        if transport == "manspider":
            reason = _target_error(host, username)
            return ("target", reason) if reason else None
        if not isinstance(root, str):
            return ("root", "root_invalid")
        if transport == "ssh":
            reason = ssh_transport.root_error(root)
            if reason is not None:
                return ("root", reason)
        elif onhost_search._root_error(root) is not None:
            return ("root", "root_not_windows_drive_path")
        if host:
            reason = _target_error(host, username)
            if reason is not None:
                return ("target", reason)
        return None

    # ------------------------------------------------------------------ nxc run
    def _run_nxc(self, transport: str, host, runner, argv: list, timeout: int,
                 output_dir) -> tuple[Any, Optional[JobResult]]:
        """Run ONE nxc command under a private per-run ``NXC_PATH`` (BLOCKER-1).

        Returns ``(run, None)`` or ``(None, <coded inconclusive JobResult>)``.
        Fails CLOSED: if the isolated directory cannot be created nxc is NOT run
        (rather than falling back to the operator's persistent nxc profile)."""
        stack = ExitStack()
        try:
            with provider_guard("nxc_isolation_error"):
                env = stack.enter_context(isolated_nxc_env(output_dir))
        except ProviderError as exc:
            stack.close()
            return None, self._inconclusive(transport, host, exc.code,
                                            private={"diagnostic_id": exc.diagnostic_id})
        with stack:                     # removes the NXC_PATH tree on every exit path
            try:
                with provider_guard("transport_error"):
                    run = runner.run(argv, env=env, timeout=timeout)
            except ProviderError as exc:
                return None, self._inconclusive(transport, host, exc.code,
                                                private={"diagnostic_id": exc.diagnostic_id})
        if getattr(run, "missing_tool", None):
            return None, self._inconclusive(transport, host, "missing_dependency:nxc",
                                            private={"missing_tool": run.missing_tool})
        return run, None

    # ------------------------------------------------------------------ local_path
    def _run_local(self, root, session: ScanSession) -> JobResult:
        try:
            with provider_guard("local_open_error"):
                fs = mount_reader._ContainedDir(str(root))
        except ProviderError as exc:
            return self._inconclusive("local_path", None, exc.code,
                                      private={"diagnostic_id": exc.diagnostic_id})
        try:
            done = self._walk_local(fs, session)
        finally:
            try:
                fs.close()
            except Exception:
                pass
        if done.get("root_unreadable"):
            return self._inconclusive("local_path", None, "root_unreadable")
        status = "incomplete" if done["partial"] else "complete"
        return self._envelope("local_path", None, status, session, done)

    def _walk_local(self, fs, session: ScanSession) -> dict:
        """Bounded stack walk over ``_ContainedDir`` -- the SAME containment
        guarantees SHARE-LOOT relies on (mnt_id pinned, symlinks never followed).
        Every candidate file (fetched or not) is scored through
        ``ScanSession.record`` -> the shared loot_rules pack.

        COVERAGE IS HONEST (round-1 HIGH-3): the TOTAL byte budget is enforced
        across files (a file is never read past what is left of it), and any
        candidate whose name marks it fetch-worthy but whose content was NOT
        scanned -- over the per-file cap, over the file/total budget, or
        unreadable -- sets ``partial`` and is counted in ``unscanned`` rather
        than silently passing as a clean ``complete``."""
        bounds = session.bounds
        deadline_at = time.monotonic() + bounds.deadline_s
        stack: list[tuple[str, int]] = [("", 0)]
        entries = 0
        partial = False
        halt = False
        unscanned = 0
        while stack and not halt:
            relpath, depth = stack.pop()
            if time.monotonic() >= deadline_at:
                partial = halt = True
                break
            try:
                listing = fs.list_dir(relpath, bounds.max_entries)
            except OSError:
                partial = True
                if not relpath:
                    return {"entries": entries, "files": session.files_fetched,
                            "partial": True, "unscanned": unscanned,
                            "root_unreadable": True}
                continue
            for name, is_dir, size in listing:
                if time.monotonic() >= deadline_at:
                    partial = halt = True
                    break
                entries += 1
                if entries > bounds.max_entries:
                    partial = halt = True
                    break
                child = f"{relpath}/{name}" if relpath else name
                if is_dir:
                    if depth < bounds.max_depth:
                        stack.append((child, depth + 1))
                    else:
                        partial = True
                    continue
                data: Optional[bytes] = None
                # Name-level "worth reading" (size-independent), then the size /
                # budget gates, so each skipped candidate is accounted for.
                if size > 0 and loot_rules.should_fetch(child, 1, bounds.max_file_bytes):
                    remaining = session.remaining_bytes()
                    if size > bounds.max_file_bytes:
                        unscanned += 1                      # oversize: content NOT scanned
                    elif session.files_fetched >= bounds.max_files or size > remaining:
                        unscanned += 1                      # budget: content NOT scanned
                    else:
                        try:
                            data = fs.read_file(child, min(bounds.max_file_bytes, remaining))
                        except OSError:
                            data = None
                        if not data:
                            unscanned += 1                  # unreadable / swapped / vanished
                session.record("local_path", "local", child, data)
        unscanned += session.content_skipped        # over the regex-work budget
        if unscanned or getattr(fs, "scan_truncated", False):
            partial = True
        return {"entries": entries, "files": session.files_fetched,
                "partial": partial, "unscanned": unscanned}

    # ------------------------------------------------------------------ winrm
    def _run_winrm(self, host, root, cred: dict, runner, session: ScanSession,
                   output_dir=None) -> JobResult:
        if runner is None:
            return self._inconclusive("winrm", host, "no_command_runner")
        if not host:
            return self._inconclusive("winrm", host, "no_target_host")
        if not cred.get("username") or not (cred.get("password") or cred.get("nt_hash")):
            return self._inconclusive("winrm", host, "missing_winrm_auth")

        bounds = session.bounds
        nonce = secrets.token_hex(12)
        command = onhost_search._search_command(
            str(root), max_depth=bounds.max_depth, max_entries=bounds.max_entries,
            max_files=bounds.max_files, max_bytes=bounds.max_file_bytes,
            max_total_bytes=bounds.max_total_bytes, deadline=bounds.deadline_s, nonce=nonce,
            prefilter=_PS_PREFILTER, extra_settings=_winrm_rule_settings())
        auth_flag, auth_value = (("-H", cred["nt_hash"]) if cred.get("nt_hash")
                                 else ("-p", cred.get("password")))
        argv = ["nxc", "winrm", str(host)]
        if cred.get("domain"):
            argv += ["-d", str(cred["domain"])]
        argv += ["-u", str(cred["username"]), auth_flag, str(auth_value), "-X", command]

        run, failed = self._run_nxc("winrm", host, runner, argv, bounds.deadline_s + 30,
                                    output_dir)
        if failed is not None:
            return failed

        stdout = getattr(run, "stdout", "") or ""
        # max_files here is the ROW cap (presence-only rows are empty-data F
        # records and are not "fetched files"); the fetched-file cap is enforced
        # below against the session budget.
        rows, done = onhost_search._parse_output(
            stdout, nonce, bounds.max_entries, bounds.max_file_bytes, bounds.max_total_bytes)
        if done is None:
            return self._inconclusive("winrm", host, "winrm_unreachable",
                                      private={"stdout": stdout})
        dropped = max(0, _count_f_records(stdout, nonce) - len(rows))
        for path, data in rows:
            if data and session.over_fetch_budget():
                dropped += 1                    # never scored: do not call it complete
                continue
            session.record("winrm", host, path, data, rel_path=relative_path(path, str(root)))
        dropped += session.content_skipped      # over the regex-work budget: not scanned
        partial = (bool(done.get("partial")) or bool(getattr(run, "timed_out", False))
                   or dropped > 0)
        if int(done.get("entries") or 0) == 0 and partial:
            # nothing was enumerated AND the reader flagged a failure: a
            # nonexistent / unreadable root, not "scanned and clean".
            return self._inconclusive("winrm", host, "root_unreadable")
        status = "incomplete" if partial else "complete"
        return self._envelope("winrm", host, status, session,
                              {"entries": done.get("entries"), "partial": partial,
                               "unscanned": dropped})

    # ------------------------------------------------------------------ ssh
    def _run_ssh(self, host, root, cred: dict, runner, session: ScanSession,
                 output_dir=None) -> JobResult:
        if runner is None:
            return self._inconclusive("ssh", host, "no_command_runner")
        if not host:
            return self._inconclusive("ssh", host, "no_target_host")
        if not cred.get("username") or not (cred.get("password") or cred.get("nt_hash")):
            return self._inconclusive("ssh", host, "missing_ssh_auth")

        bounds = session.bounds
        nonce = secrets.token_hex(12)
        try:
            with provider_guard("invalid_root"):
                wrapper = ssh_transport.build_wrapper(
                    str(root), nonce, max_depth=bounds.max_depth,
                    max_entries=bounds.max_entries, max_files=bounds.max_files,
                    max_file_bytes=bounds.max_file_bytes,
                    max_total_bytes=bounds.max_total_bytes, deadline_s=bounds.deadline_s)
        except ProviderError as exc:        # defense in depth: _input_error already ran
            return self._inconclusive("ssh", host, exc.code,
                                      private={"diagnostic_id": exc.diagnostic_id})
        command = ssh_transport.ship(wrapper)
        argv = ssh_transport.nxc_ssh_argv(host, cred, command)

        run, failed = self._run_nxc("ssh", host, runner, argv, bounds.deadline_s + 30,
                                    output_dir)
        if failed is not None:
            return failed

        stdout = getattr(run, "stdout", "") or ""
        rows, done = ssh_transport.parse_records(
            stdout, nonce, max_files=bounds.max_files, max_bytes=bounds.max_file_bytes,
            max_total_bytes=bounds.max_total_bytes, max_rows=bounds.max_entries)
        if done is None:
            return self._inconclusive("ssh", host, "ssh_unreachable",
                                      private={"stdout": stdout})
        if not done["root_ok"]:
            # nonexistent / not-a-directory / unreadable root: "could not scan",
            # never "scanned, nothing found".
            return self._inconclusive("ssh", host, "root_unreadable")
        if not done["rules_ok"]:
            return self._inconclusive("ssh", host, "rules_unusable")
        # ``dropped``: records this side refused; ``unscanned``: candidates the
        # remote skipped or read only in part (oversize / swapped / unreadable /
        # grew past what was read)
        dropped = int(done.get("dropped") or 0) + int(done.get("unscanned") or 0)
        for path, data in rows:
            session.record("ssh", host, path, data, rel_path=relative_path(path, str(root)))
        dropped += session.content_skipped      # over the regex-work budget: not scanned
        partial = (bool(done.get("partial")) or bool(getattr(run, "timed_out", False))
                   or dropped > 0 or done.get("find_rc") != 0)
        status = "incomplete" if partial else "complete"
        return self._envelope("ssh", host, status, session,
                              {"entries": done.get("entries"), "partial": partial,
                               "unscanned": dropped})

    # ------------------------------------------------------------------ envelope
    def _inconclusive(self, transport: str, host, code: str,
                      private: Optional[dict] = None) -> JobResult:
        return make_job_result(
            self.id, "technique", "inconclusive",
            public={"capability_id": self.id, "status": "inconclusive",
                    "transport": transport,
                    **({"target_host": host} if transport != "manspider" else {}),
                    "error_code": code},
            private=private)

    def _envelope(self, transport: str, host, status: str, session: ScanSession,
                 done: dict) -> JobResult:
        """PUBLIC-safe envelope: coded status + session.public_summary() (counts +
        opaque loc ids + rule-class labels only) + the done marker's entries/
        partial/unscanned. The raw loc->path map and every SecretReveal stay
        PRIVATE, reachable only via ``JobResult.private``."""
        public = {
            "capability_id": self.id,
            "status": status,
            "transport": transport,
            "target_host": host,
            "entries": done.get("entries"),
            "partial": bool(done.get("partial")),
            "unscanned": int(done.get("unscanned") or 0),
            **session.public_summary(),
        }
        private = {"detail": session.private_detail()}
        return make_job_result(self.id, "technique", status, public=public, private=private)
