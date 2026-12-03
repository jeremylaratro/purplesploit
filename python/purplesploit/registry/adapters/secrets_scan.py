"""SECRETS-SCAN -- one secret-safe redaction/detection layer over three bounded
file-access transports (mounted/local path, winrm, ssh).

Every transport fetches candidate ``(path, bytes)`` pairs through its own
bounded reader, then feeds them through the EXACT SAME
:mod:`purplesploit.validation.executors.loot_rules` pack via
:class:`purplesploit.registry.adapters._secrets_scan_common.ScanSession` (#1):

* ``local_path`` reuses SHARE-LOOT's descriptor-anchored
  :class:`purplesploit.validation.executors.mount_reader._ContainedDir` --
  mnt_id-pinned, ``O_NOFOLLOW``/``O_PATH``, so a hostile/attacker-controlled
  tree cannot symlink- or ``..``-escape the scan root.
* ``winrm`` reuses :mod:`purplesploit.validation.executors.onhost_search`'s
  existing bounded PowerShell reader (``_search_command`` / ``_parse_output``)
  UNCHANGED -- same nonce-framed wire format, same remote bounds.
* ``ssh`` (NEW) ships a bounded bash wrapper over ``nxc ssh``
  (:mod:`purplesploit.registry.adapters._secrets_scan_ssh`), mirroring the
  base64-shipped / nonce-framed / remote-bounded pattern in
  :mod:`purplesploit.registry.adapters.aranum`.

A fourth, SMB content-spider transport is a separate later task and is
deliberately NOT built here.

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

import secrets
import time
from dataclasses import replace
from typing import Any, Optional

from . import _secrets_scan_ssh as ssh_transport
from ._secrets_scan_common import ScanBounds, ScanSession
from ..schema import CanonicalParamSpec, SOURCE_VALIDATION
from ..spec import (CapabilityProvider, CapabilitySpec, PreparedCapability,
                    JobResult, Runtime, make_job_result, provider_guard,
                    ProviderError)
from ...validation.executors import loot_rules, onhost_search
from ...validation.executors import mount_reader

_TRANSPORTS: tuple[str, ...] = ("local_path", "winrm", "ssh")
_DEFAULTS = ScanBounds()


def _schema() -> list[CanonicalParamSpec]:
    return [
        CanonicalParamSpec(name="transport", kind="str", required=True,
                           choices=_TRANSPORTS,
                           description="Bounded reader to use (one detection pass behind all three).",
                           rationale="SAME loot_rules pack scores every transport identically.",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="target_host", kind="target_host", required=False,
                           description="Remote host (winrm/ssh transports only).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="root", kind="path", required=True,
                           description="Root directory to scan (local path or remote path).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="username", kind="str", required=False,
                           description="Remote auth username (winrm/ssh).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="password", kind="str", required=False, secret=True,
                           description="Remote auth password (winrm/ssh).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="nt_hash", kind="str", required=False, secret=True,
                           description="Remote auth NT hash (winrm, or ssh via nxc -H).",
                           source=SOURCE_VALIDATION),
        CanonicalParamSpec(name="domain", kind="str", required=False,
                           description="Auth domain (winrm).", source=SOURCE_VALIDATION),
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
    """Secret-safe, transport-agnostic secrets scan (local path / winrm / ssh)."""

    @property
    def id(self) -> str:
        return "validation/SECRETS-SCAN"

    def describe(self) -> CapabilitySpec:
        return CapabilitySpec(
            id=self.id, name="SECRETS-SCAN", category="loot",
            surface_kind="technique", execution_mode="sync",
            description="Bounded secret/credential scan over a shared loot_rules "
                       "pack across local-path/winrm/ssh transports.",
            cred_requirements=("username", "credential"),
            coarse_params=(),
            metadata={
                "read_only": True,
                "mutating": False,
                # winrm/ssh perform bounded remote code execution (read-only intent,
                # same destructive-gate posture as onhost_search/aranum privesc-enum).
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
        }
        prebound = {k: v for k, v in prebound.items() if v is not None}
        bound = []
        for p in _schema():
            pre = prebound.get(p.name)
            public_default = None if p.secret else (pre if pre is not None else p.default)
            bound.append(replace(p, default=public_default, resolved=pre is not None))

        runner = runtime.command_runner
        authorizer = runtime.authorizer

        def execute(provided: dict) -> JobResult:
            values = {p.name: (prebound.get(p.name) if prebound.get(p.name) is not None
                               else p.default) for p in bound}
            values.update(provided)
            return self._run(values, runner, authorizer)

        return PreparedCapability(spec, bound, execute,
                                  cred_requirements=spec.cred_requirements,
                                  prebound=prebound)

    # ------------------------------------------------------------------ dispatch
    def _run(self, values: dict, runner, authorizer) -> JobResult:
        transport = str(values.get("transport") or "").strip().lower()
        host = values.get("target_host")
        root = values.get("root")

        if transport not in _TRANSPORTS:
            return self._inconclusive(transport or "unknown", host, "unsupported_transport")
        if not root:
            return self._inconclusive(transport, host, "no_root")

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
                            "transport": transport, "target_host": host,
                            "error_code": "gate_denied"})

        bounds = ScanBounds.clamp(values)
        session = ScanSession(bounds=bounds)
        cred = {k: values.get(k) for k in ("username", "password", "nt_hash", "domain")}

        if transport == "local_path":
            return self._run_local(root, session)
        if transport == "winrm":
            return self._run_winrm(host, root, cred, runner, session)
        return self._run_ssh(host, root, cred, runner, session)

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
        status = "incomplete" if done["partial"] else "complete"
        return self._envelope("local_path", None, status, session, done)

    def _walk_local(self, fs, session: ScanSession) -> dict:
        """Bounded stack walk over ``_ContainedDir`` -- the SAME containment
        guarantees SHARE-LOOT relies on (mnt_id pinned, symlinks never followed).
        Every candidate file (fetched or not) is scored through
        ``ScanSession.record`` -> the shared loot_rules pack."""
        bounds = session.bounds
        deadline_at = time.monotonic() + bounds.deadline_s
        stack: list[tuple[str, int]] = [("", 0)]
        entries = 0
        partial = False
        while stack and not partial:
            relpath, depth = stack.pop()
            if time.monotonic() >= deadline_at:
                partial = True
                break
            try:
                listing = fs.list_dir(relpath, bounds.max_entries)
            except OSError:
                partial = True
                continue
            for name, is_dir, size in listing:
                if time.monotonic() >= deadline_at:
                    partial = True
                    break
                entries += 1
                if entries > bounds.max_entries:
                    partial = True
                    break
                child = f"{relpath}/{name}" if relpath else name
                if is_dir:
                    if depth < bounds.max_depth:
                        stack.append((child, depth + 1))
                    else:
                        partial = True
                    continue
                data: Optional[bytes] = None
                if (not session.over_fetch_budget()
                        and loot_rules.should_fetch(child, size, bounds.max_file_bytes)):
                    try:
                        data = fs.read_file(child, bounds.max_file_bytes)
                    except OSError:
                        data = None
                session.record("local_path", "local", child, data)
        return {"entries": entries, "files": session.files_fetched, "partial": partial}

    # ------------------------------------------------------------------ winrm
    def _run_winrm(self, host, root, cred: dict, runner, session: ScanSession) -> JobResult:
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
            max_total_bytes=bounds.max_total_bytes, deadline=bounds.deadline_s, nonce=nonce)
        auth_flag, auth_value = (("-H", cred["nt_hash"]) if cred.get("nt_hash")
                                 else ("-p", cred.get("password")))
        argv = ["nxc", "winrm", str(host)]
        if cred.get("domain"):
            argv += ["-d", str(cred["domain"])]
        argv += ["-u", str(cred["username"]), auth_flag, str(auth_value), "-X", command]

        try:
            with provider_guard("transport_error"):
                run = runner.run(argv, timeout=bounds.deadline_s + 30)
        except ProviderError as exc:
            return self._inconclusive("winrm", host, exc.code,
                                      private={"diagnostic_id": exc.diagnostic_id})
        if getattr(run, "missing_tool", None):
            return self._inconclusive("winrm", host, "missing_dependency:nxc",
                                      private={"missing_tool": run.missing_tool})

        rows, done = onhost_search._parse_output(
            getattr(run, "stdout", "") or "", nonce,
            bounds.max_files, bounds.max_file_bytes, bounds.max_total_bytes)
        if done is None:
            return self._inconclusive("winrm", host, "winrm_unreachable",
                                      private={"stdout": getattr(run, "stdout", "")})
        for path, data in rows:
            session.record("winrm", host, path, data)
        partial = bool(done.get("partial")) or bool(getattr(run, "timed_out", False))
        status = "incomplete" if partial else "complete"
        return self._envelope("winrm", host, status, session,
                              {"entries": done.get("entries"), "partial": partial})

    # ------------------------------------------------------------------ ssh
    def _run_ssh(self, host, root, cred: dict, runner, session: ScanSession) -> JobResult:
        if runner is None:
            return self._inconclusive("ssh", host, "no_command_runner")
        if not host:
            return self._inconclusive("ssh", host, "no_target_host")
        if not cred.get("username") or not (cred.get("password") or cred.get("nt_hash")):
            return self._inconclusive("ssh", host, "missing_ssh_auth")

        bounds = session.bounds
        nonce = secrets.token_hex(12)
        wrapper = ssh_transport.build_wrapper(
            str(root), nonce, max_depth=bounds.max_depth, max_entries=bounds.max_entries,
            max_files=bounds.max_files, max_file_bytes=bounds.max_file_bytes,
            max_total_bytes=bounds.max_total_bytes, deadline_s=bounds.deadline_s)
        command = ssh_transport.ship(wrapper)
        argv = ssh_transport.nxc_ssh_argv(host, cred, command)

        try:
            with provider_guard("transport_error"):
                run = runner.run(argv, timeout=bounds.deadline_s + 30)
        except ProviderError as exc:
            return self._inconclusive("ssh", host, exc.code,
                                      private={"diagnostic_id": exc.diagnostic_id})
        if getattr(run, "missing_tool", None):
            return self._inconclusive("ssh", host, "missing_dependency:nxc",
                                      private={"missing_tool": run.missing_tool})

        rows, done = ssh_transport.parse_records(getattr(run, "stdout", "") or "", nonce)
        if done is None:
            return self._inconclusive("ssh", host, "ssh_unreachable",
                                      private={"stdout": getattr(run, "stdout", "")})
        for path, data in rows:
            session.record("ssh", host, path, data)
        partial = bool(done.get("partial")) or bool(getattr(run, "timed_out", False))
        status = "incomplete" if partial else "complete"
        return self._envelope("ssh", host, status, session,
                              {"entries": done.get("entries"), "partial": partial})

    # ------------------------------------------------------------------ envelope
    def _inconclusive(self, transport: str, host, code: str,
                      private: Optional[dict] = None) -> JobResult:
        return make_job_result(
            self.id, "technique", "inconclusive",
            public={"capability_id": self.id, "status": "inconclusive",
                    "transport": transport, "target_host": host, "error_code": code},
            private=private)

    def _envelope(self, transport: str, host, status: str, session: ScanSession,
                 done: dict) -> JobResult:
        """PUBLIC-safe envelope: coded status + session.public_summary() (counts +
        opaque loc ids + rule-class labels only) + the done marker's entries/
        partial. The raw loc->path map and every SecretReveal stay PRIVATE,
        reachable only via ``JobResult.private``."""
        public = {
            "capability_id": self.id,
            "status": status,
            "transport": transport,
            "target_host": host,
            "entries": done.get("entries"),
            "partial": bool(done.get("partial")),
            **session.public_summary(),
        }
        private = {"detail": session.private_detail()}
        return make_job_result(self.id, "technique", status, public=public, private=private)
