"""SHARE-LOOT validation executor -- SMB (S1) + NFS (S2) share discovery + crawl.

The first joint Windows/Linux module (S1 = SMB; S2 = NFS). The crawl + loot engine
below is transport-agnostic (``_Crawler`` / ``loot_rules``); the transport is chosen
by ``config.share_protocol`` and only discovery + the read-only reader differ (SMB:
impacket here; NFS: :mod:`nfs_reader`). READ-ONLY by construction, injection-safe by
construction, secret-safe by construction:

- **Discovery + crawl use a PROGRAMMATIC client** -- impacket ``SMBConnection`` (SMB)
  or pyNfsClient NFSv3 (NFS) -- through a narrow read-only interface
  (:class:`ShareReader`: ``list_shares`` / ``list_dir`` / ``read_file`` / ``close``
  only). There is NO ``smbclient -c`` command string, so no shell / command-parser
  injection (plan review r1 #2). NFS export discovery is MULTI-METHOD (programmatic +
  showmount + nmap + rpcinfo), each CLI method an argv list (no shell string), so
  showmount alone cannot hide an export.
- **Access mode (``config.share_access_mode``):** ``crawl`` (default) reads via the
  programmatic client -- no local mount, no ``os.walk``, so no TOCTOU / symlink-escape
  by construction. ``mount`` (S1b) uses the kernel SMB/NFS client (dialects the libs
  can't) and crawls the mounted, attacker-controlled tree with DESCRIPTOR-ANCHORED
  containment (``mnt_id``-pinned openat walk, ``O_NOFOLLOW``/``O_PATH``; see
  :mod:`mount_reader`) so a symlink / ``..`` / cross-mount cannot escape.
- **Opaque location IDs** (r1 #5): a file/dir path can CONTAIN a secret, so a raw
  path NEVER enters a receipt. Each crawled path gets ``loc:<rand>``; the raw
  ``id -> {host,share,path,size,...}`` map goes ONLY to the operator's out-of-band
  store (created ``O_EXCL`` mode ``0600``). Share NAMES (the SMB access-control
  catalog) are the justified safe-name policy the review allowed.
- **Bounds enforced DURING traversal** (r2 #4): a per-directory retained-entry cap,
  total entries / files / shares, max depth, and a whole-run wall-clock deadline
  checked before EVERY network op -- a bound hit yields an explicit ``partial``
  outcome, never a silent truncation. A ``(share, path)`` visited-set breaks cycles.
- **Honest, exhaustive coverage** (r1 #7, S1-review): per-host/share outcome
  (``listed`` fully / ``partial`` / ``denied`` / ``unreachable`` / ``not_crawled``);
  a denied SUBTREE or an omitted share makes coverage incomplete; terminal ``ok``
  (observed access) is True ONLY when a directory was actually listed -- a budget
  that expired before the first listing is NOT a success.

Terminal: ``share_inventory`` (ok = at least one directory listed read-only). A
DISCOVERY result, never a credential capability. ``mutating=False``; no rollback.

Known residual (documented): impacket ``listPath`` materializes one directory's
entries as a list before returning; a per-directory cap bounds what is RETAINED,
and the whole-run deadline bounds wall-clock, but a single pathologically huge
directory's transient listing is bounded by the deadline rather than streamed. A
paged-listing follow-up is tracked (S1b).
"""
from __future__ import annotations

import json
import ipaddress
import os
import secrets
import socket
import time
from pathlib import Path
from typing import Any, Callable, Optional

from ..recommend import ParamSpec, ParamValue, values
from .. import proof, states
from . import loot_rules, nfs_reader, mount_reader
from ._reveal_common import loot_secrets
from .base import (SecretReveal, ValidationExecutor, ExecutorContext, StepRecord, Capability, CAP_PASSWORD,
                   classify_missing_dependency)


# ------------------------------------------------------------ read-only SMB reader
class _Entry:
    __slots__ = ("name", "is_dir", "size")

    def __init__(self, name: str, is_dir: bool, size: int):
        self.name, self.is_dir, self.size = name, bool(is_dir), int(size or 0)


class ShareReader:
    """The NARROW read-only SMB interface the executor is allowed to use. Exposes
    ONLY enumeration + listing -- never a write/delete/mkdir -- so the read-only
    invariant holds by construction (the executor cannot mutate a share)."""

    def list_shares(self) -> list[str]:            # pragma: no cover - interface
        raise NotImplementedError

    def list_dir(self, share: str, path: str, limit: int) -> list[_Entry]:  # pragma: no cover
        raise NotImplementedError

    def read_file(self, share: str, path: str, max_bytes: int) -> bytes:  # pragma: no cover
        """Read AT MOST ``max_bytes`` of a file (stop mid-file at the cap). Read-only."""
        raise NotImplementedError

    def close(self) -> None:                       # pragma: no cover - interface
        raise NotImplementedError


class _ImpacketReader(ShareReader):
    """``ShareReader`` over an impacket ``SMBConnection`` -- read ops only."""

    def __init__(self, conn):
        self._c = conn

    def list_shares(self) -> list[str]:
        out: list[str] = []
        for s in self._c.listShares():
            name = s["shi1_netname"]
            name = name[:-1] if name.endswith("\x00") else name
            out.append(name)
        return out

    def list_dir(self, share: str, path: str, limit: int) -> list[_Entry]:
        spec = (path.rstrip("/\\") + "/*") if path not in ("", "/", "\\") else "*"
        out: list[_Entry] = []
        for f in self._c.listPath(share, spec):
            n = f.get_longname()
            if n in (".", ".."):
                continue
            out.append(_Entry(n, f.is_directory() != 0, f.get_filesize()))
            if len(out) > max(0, int(limit)):      # retain at most limit+1 (overflow detectable)
                break
        return out

    def read_file(self, share: str, path: str, max_bytes: int) -> bytes:
        cap = max(0, int(max_bytes))
        buf = bytearray()

        class _Stop(Exception):
            pass

        def _cb(data: bytes):
            buf.extend(data)
            if len(buf) >= cap:
                raise _Stop()                      # bounded: stop mid-file at the cap

        try:
            self._c.getFile(share, path.replace("/", "\\"), _cb)   # read-only transfer
        except _Stop:
            pass
        except Exception:
            return b""
        return bytes(buf[:cap])

    def close(self) -> None:
        try:
            self._c.close()
        except Exception:
            pass


def _impacket_reader(cfg, host: str, timeout: int) -> ShareReader:
    """Default factory: a read-only impacket SMB session to ``host`` (password or
    NT-hash auth from ``cfg``). Imported lazily so the module loads without
    impacket (tests inject a fake reader)."""
    remote_name = host
    connect_host = host
    if getattr(cfg, "use_kerberos_cache", False):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            try:
                remote_name = socket.gethostbyaddr(host)[0]
            except OSError as exc:
                raise ValueError("Kerberos SMB requires a resolvable host name") from exc
            try:
                ipaddress.ip_address(remote_name)
            except ValueError:
                pass
            else:
                raise ValueError("Kerberos SMB requires a resolvable host name")
        if remote_name == host and cfg.dns_server:
            try:
                infos = socket.getaddrinfo(host, 445, type=socket.SOCK_STREAM)
                connect_host = infos[0][4][0]
            except OSError:
                from dns import resolver
                lookup = resolver.Resolver(configure=False)
                lookup.nameservers = [cfg.dns_server]
                lookup.timeout = min(timeout, 3)
                lookup.lifetime = min(timeout, 3)
                try:
                    connect_host = str(lookup.resolve(host, "A")[0])
                except Exception as exc:
                    raise ValueError("Kerberos SMB requires a resolvable host name") from exc
    from impacket.smbconnection import SMBConnection
    conn = SMBConnection(remote_name, connect_host, sess_port=445, timeout=timeout)
    lm = nt = ""
    if getattr(cfg, "nt_hash", None):
        parts = cfg.nt_hash.split(":")
        nt = parts[-1]
        lm = parts[0] if len(parts) > 1 and parts[0] else "aad3b435b51404eeaad3b435b51404ee"
    if getattr(cfg, "use_kerberos_cache", False):
        conn.kerberosLogin(cfg.username or "", "", cfg.domain or "",
                           kdcHost=cfg.kdc_host or cfg.dc_ip, useCache=True)
    else:
        conn.login(cfg.username or "", "" if nt else (cfg.password or ""),
                   cfg.domain or "", lm, nt)
    return _ImpacketReader(conn)


# ------------------------------------------------------------------- the executor
class ShareLootExecutor(ValidationExecutor):
    recovers_credentials = True
    technique = "SHARE-LOOT"
    technique_class = "share_loot"
    terminal_kind = "share_inventory"
    mutating = False
    verified_recipe = True                        # an authorized lab member host: ordinary SMB shares listed read-only
    accepts_service_auth = True
    pre = frozenset({states.S0_USER_CREDS})
    eff = frozenset({states.S_LOOTED_CREDS})      # S4: may produce usable looted credentials
    recipe_ref = ("SHARE-LOOT = SMB (impacket listShares+listPath) or NFS (pyNfsClient "
                  "multi-method export discovery + readdirplus) -- read-only, bounded, "
                  "opaque IDs + loot search + GPP-cpassword creds")

    reader_factory = staticmethod(_impacket_reader)   # test seam (ctx.share_reader_factory overrides)

    def _default_factory(self, protocol: str) -> Callable:
        """The read-only reader factory for this transport (NFS adds S2)."""
        if protocol == "nfs":
            return nfs_reader.nfs_reader_factory
        return type(self).reader_factory

    def _discover(self, ctx, cfg, protocol, reader, host, crawler, discovery_log) -> list[str]:
        """Enumerate shares/exports. SMB: one programmatic listShares. NFS: the
        multi-method UNION (programmatic export + showmount + nmap + rpcinfo), so a
        single wrong source cannot hide an export (owner directive)."""
        if protocol == "nfs":
            exports, methods = nfs_reader.nfs_discover(
                ctx.runner, reader, host, crawler.op_timeout(cfg.tool_timeout_s))
            discovery_log.append({"host": host, "methods": methods})
            return exports
        return reader.list_shares()

    def param_specs(self, ctx: ExecutorContext, finding) -> list[ParamSpec]:
        e = finding.entity or {}
        return [
            ParamSpec(name="hosts", kind="free",
                      description="Comma-separated hosts to enumerate SMB shares on "
                                  "(defaults to the finding host + configured extra targets).",
                      recommended=e.get("hosts") or finding.host or "",
                      rationale="Scope of the share discovery.", required=False),
        ]

    def target_identity(self, ctx, finding, params) -> dict[str, Any]:
        host = finding.host or ""
        return dict(ctx.config.resolve_target_identity(host)) if host else dict(finding.entity)

    def chain_pre(self, ctx, finding) -> frozenset:
        """Allow a same-host service-ticket front to feed SMB search."""
        host = (finding.host or "").strip()
        return self.pre | (frozenset({states.local_admin_for(host)}) if host else frozenset())

    def steps_preview(self, ctx, finding, params) -> list[str]:
        if getattr(ctx.config, "share_protocol", "smb") == "nfs":
            return ["multi-method NFS export discovery (Mount.export + showmount + nmap + rpcinfo)",
                    "pyNfsClient readdirplus/lookup/read crawl with bounds -> opaque-ID inventory",
                    "raw path map -> operator out-of-band store; receipt carries opaque IDs only"]
        return ["impacket SMBConnection.listShares() per host (read-only)",
                "recursive listPath() with bounds -> opaque-ID inventory (no content fetched)",
                "raw path map -> operator out-of-band store; receipt carries opaque IDs only"]

    def _hosts(self, ctx, finding, params) -> list[str]:
        v = values(params)
        raw = (v.get("hosts") or "").strip()
        hosts = [h.strip() for h in raw.split(",") if h.strip()] if raw else []
        if not hosts and finding.host:
            hosts = [finding.host]
        for t in (getattr(ctx.config, "extra_targets", None) or []):
            if t and t not in hosts:
                hosts.append(t)
        return hosts

    def accepts_service_credential(self, ctx, finding, credential) -> bool:
        if (getattr(credential, "auth_scope", "service") != "service" or
                credential.auth_service.casefold() != "cifs" or
                getattr(ctx.config, "share_protocol", "smb") != "smb"):
            return False
        hosts = self._hosts(ctx, finding, self._params(ctx, finding))
        return bool(hosts) and all(
            host.casefold().rstrip(".") == credential.auth_host.casefold().rstrip(".")
            for host in hosts)

    # --------------------------------------------------------------- execute
    def revealed_secrets(self, artifact: dict) -> list[SecretReveal]:
        return list(artifact.get("_reveal", []))

    def execute(self, ctx: ExecutorContext, finding, params) -> dict:
        # Private recovery channel, populated before downstream proof/cleanup.
        artifact = {"_reveal": []}
        ctx._pending_reveal_artifact = artifact

        def finish_artifact(*args):
            artifact.update(self._artifact(*args))
            return artifact

        cfg = ctx.config
        steps: list[StepRecord] = []
        errors: list[str] = []
        gate = {"classifier": "not_required", "op": None}

        def rec(name, ok, note=""):
            steps.append(StepRecord(name=name, ok=ok, argv_display=[], returncode=None, note=note))

        mode = getattr(cfg, "share_access_mode", "crawl")
        if mode not in ("crawl", "mount"):        # unknown mode -> fail closed (never a false success)
            errors.append(f"inconclusive:unknown_access_mode:{mode}")
            rec("access_mode", False, f"unknown mode={mode}")
            return finish_artifact(steps, gate, None, False, errors)

        # GAP-2 / ITEM E: --share-local-path (repeatable) short-circuits network discovery --
        # the crawl targets are trees the operator already mounted, so no hosts/discovery.
        local_paths = list(getattr(cfg, "share_local_paths", None) or [])

        hosts = self._hosts(ctx, finding, params)
        if not hosts and not local_paths:
            errors.append("no_target_hosts")
            return finish_artifact(steps, gate, None, False, errors)

        protocol = getattr(cfg, "share_protocol", "smb")
        if not local_paths and cfg.service_auth_host and (protocol != "smb" or
                                      (cfg.service_auth_class or "").casefold() != "cifs" or any(
                host.casefold().rstrip(".") != cfg.service_auth_host.casefold().rstrip(".")
                for host in hosts)):
            errors.append("service_ticket_target_unsupported")
            return finish_artifact(steps, gate, None, False, errors)
        discovery_log: list[dict] = []
        mount_any = False
        used_mount_reader = False
        mount_priv_unavail = False
        smb_hash_unsupported = False
        symlinks_skipped = 0
        special_skipped = 0
        # Reader factory: a test seam (ctx.share_reader_factory) wins outright; else the
        # programmatic reader for `protocol`, wrapped in a MountReader for mount mode --
        # same programmatic DISCOVERY, kernel-mounted CONTAINED access (S1b).
        if getattr(ctx, "share_reader_factory", None):
            factory: Callable = ctx.share_reader_factory
        elif mode == "mount":
            def factory(c, host, timeout):
                disc = self._default_factory(protocol)(c, host, timeout)
                return mount_reader.MountReader(c, host, protocol, disc, ctx.runner)
        else:
            factory = self._default_factory(protocol)
        out_dir = Path(ctx.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        store_dir = Path(getattr(cfg, "loot_store_dir", None) or (out_dir / "loot-store"))
        store_dir.mkdir(parents=True, exist_ok=True)

        crawler = _Crawler(cfg, artifact["_reveal"])
        per_share: list[dict] = []
        hosts_skipped = 0

        # GAP-2 / ITEM E local-path crawl: validate + crawl EACH operator-mounted tree in
        # place, then skip the network host loop. The raw mountpoint never enters the
        # receipt (synthetic LOCAL_HOST + per-path opaque share label; file paths are
        # loc:<rand>); containment is identical to mount mode. Per-path FAIL-CLOSED: one
        # bad/non-mountpoint path is its own inconclusive:not_a_mountpoint while the others
        # still crawl -- the whole run is never aborted and a bad path is never silently
        # skipped. The HIGH-3 hardening (component-wise O_NOFOLLOW, mnt-id+fstype pin across
        # check->open->post-open) runs independently for EACH path via LocalMountReader.
        for i, lp in enumerate(local_paths):
            share_label = f"{mount_reader.LOCAL_SHARE}-{i}"   # opaque, no raw path
            try:
                reader = mount_reader.LocalMountReader(cfg, str(lp), runner=ctx.runner)
            except OSError as exc:
                # _Contained (a verification failure: absent / symlinked / swapped /
                # unreadable identity) IS an OSError; a plain OSError (e.g. a stale/erroring
                # first mount raising in os.fstat during _ContainedDir construction) must
                # ALSO be caught PER PATH -- it must not escape the loop as an
                # executor_exception and stop the remaining paths from crawling (MEDIUM-1).
                if "inconclusive:not_a_mountpoint" not in errors:
                    errors.append("inconclusive:not_a_mountpoint")
                ctx._private_errors.append(f"local mountpoint validation failed [{i}]: {exc}")
                rec(f"local_path[{i}]", False, "share_local_path is not a usable mountpoint "
                    "(absent / symlinked / swapped / unreadable identity / stale mount) -- "
                    "fail closed; mount the share first and pass its real mountpoint")
                per_share.append({"host": mount_reader.LOCAL_HOST, "share": None,
                                  "outcome": "not_crawled"})
                continue
            used_mount_reader = True
            rec(f"local_path[{i}]", True,
                "crawling operator-mounted path in place (no mount/umount performed)")
            try:
                per_share.append(crawler.crawl_share(reader, mount_reader.LOCAL_HOST, share_label))
            finally:
                reader.close()                        # finding #7: releases fds, never umounts
                mount_any = mount_any or reader.mount_succeeded
                symlinks_skipped += reader.symlinks_skipped
                special_skipped += reader.special_skipped
        if local_paths:
            hosts = [mount_reader.LOCAL_HOST]             # coverage host count = the local trees

        for host in (hosts if not local_paths else []):
            if crawler.past_deadline():            # deadline bounds network work (r2 #2) -- stop connecting
                hosts_skipped += 1
                per_share.append({"host": host, "share": None, "outcome": "not_crawled"})
                continue
            reader = None
            try:
                reader = factory(cfg, host, crawler.op_timeout(cfg.tool_timeout_s))
            except Exception as exc:
                ctx._private_errors.append(f"{host}: {exc}")
                dep = classify_missing_dependency(exc)
                if dep is not None:               # a missing lib is NOT the host being unreachable
                    per_share.append({"host": host, "share": None, "outcome": dep})
                    rec("connect", False, f"{host}: {dep}")
                elif isinstance(exc, PermissionError):
                    # A LOCAL privilege limit (e.g. the NFS reader needs a reserved
                    # source port <1024, unavailable to a non-root operator) is NOT
                    # the target being unreachable -- naming it "unreachable" sends
                    # the operator to debug the network/target instead of their own
                    # privileges. Report it distinctly.
                    per_share.append({"host": host, "share": None, "outcome": "privilege_required"})
                    rec("connect", False, f"{host}: privilege_required ({exc})")
                else:
                    per_share.append({"host": host, "share": None, "outcome": "unreachable"})
                    rec("connect", False, f"{host}: unreachable")
                continue
            try:
                if crawler.past_deadline():
                    per_share.append({"host": host, "share": None, "outcome": "not_crawled"})
                    continue
                try:
                    all_shares = self._discover(ctx, cfg, protocol, reader, host,
                                                crawler, discovery_log)
                except Exception as exc:
                    ctx._private_errors.append(f"{host} list_shares: {exc}")
                    dep = classify_missing_dependency(exc)
                    if dep is not None:           # a missing lib is NOT the share being denied
                        per_share.append({"host": host, "share": None, "outcome": dep})
                        rec("list_shares", False, f"{host}: {dep}")
                    else:
                        per_share.append({"host": host, "share": None, "outcome": "denied"})
                        rec("list_shares", False, f"{host}: share enum denied")
                    continue
                # Servers commonly enumerate ADMIN$/C$ before ordinary file
                # shares. A bounded crawl must visit the latter first or a
                # large administrative tree can consume the entire run budget.
                shares = sorted(all_shares, key=lambda name: (
                    str(name).endswith("$"), str(name).casefold()
                ))[: cfg.share_max_shares]
                if len(all_shares) > len(shares):          # share cap omitted some (r1-review #4)
                    crawler.shares_omitted += len(all_shares) - len(shares)
                rec("list_shares", True, f"{host}: {len(all_shares)} shares"
                    + (f" ({crawler.shares_omitted} over cap)" if crawler.shares_omitted else ""))
                for share in shares:
                    per_share.append(crawler.crawl_share(reader, host, share))
            finally:
                if reader is not None:
                    reader.close()
                    if isinstance(reader, mount_reader.MountReader):   # aggregate after close
                        used_mount_reader = True
                        mount_any = mount_any or reader.mount_succeeded
                        mount_priv_unavail = mount_priv_unavail or reader.mount_privilege_unavailable
                        smb_hash_unsupported = smb_hash_unsupported or reader.smb_hash_mount_unsupported
                        symlinks_skipped += reader.symlinks_skipped
                        special_skipped += reader.special_skipped

        # Mount mode fail-closed: if a MountReader was used but NO share could be mounted,
        # the result is INCONCLUSIVE, never a (false) success -- and WHY is attributed
        # honestly (BUG-0 D6 / BUG-1), never a misleading "unreachable":
        #   - `sudo -n` refused / sudo absent -> mount_privilege_unavailable (operator fix)
        #   - NT-hash-only SMB auth (mount.cifs can't)  -> smb_hash_mount_unsupported
        #   - otherwise a genuine mount/tooling failure  -> mount_unavailable
        # (A mounted-but-unreadable share remains a per-share `denied`; plan-review #3.)
        if mode == "mount" and used_mount_reader and not mount_any:
            classified = False
            if mount_priv_unavail:
                errors.append("inconclusive:mount_privilege_unavailable")
                rec("mount_privilege", False,
                    "sudo -n could not elevate mount/umount; grant NOPASSWD for "
                    "mount.cifs/mount.nfs/umount, run as root, or use --share-local-path")
                classified = True
            if smb_hash_unsupported:
                errors.append("inconclusive:smb_hash_mount_unsupported")
                rec("smb_mount", False,
                    "mount.cifs cannot authenticate with an NT hash; supply a password, "
                    "use Kerberos, or mount the share yourself and pass --share-local-path")
                classified = True
            if not classified:
                errors.append("inconclusive:mount_unavailable")

        # Persist the raw opaque-ID -> path map to the OPERATOR store ONLY, created
        # EXCLUSIVELY with mode 0600 (no 0644 window -- r1-review #6).
        store_ref = store_dir / f"share-loot-{secrets.token_hex(6)}.json"
        try:
            fd = os.open(str(store_ref), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(crawler.store, fh, indent=2)   # raw paths + loot detail (values) -> operator only
        except OSError as exc:
            ctx._private_errors.append(f"store write: {exc}")
            errors.append("loot_store_unwritable")

        coverage = crawler.coverage(per_share, hosts_skipped)
        any_listed = crawler.any_dir_listed            # OBSERVED ACCESS = a real listing (r1-review #5)
        # The receipt `complete` means the EDGE DID ITS JOB (observed access), so a
        # bounded/partial crawl still yields its loot + produced capabilities. EXHAUSTIVE
        # COVERAGE is a separate dimension: coverage["complete"] + the partial:* errors
        # (the edge never CLAIMS exhaustive coverage when it is partial).
        complete = bool(any_listed)
        if coverage["truncated"]:
            errors.append("partial:bounds_reached")
        if coverage["deadline_hit"]:
            errors.append("partial:deadline")
        if coverage["shares_omitted"]:
            errors.append("partial:share_cap")
        if coverage["incomplete_subtrees"]:
            errors.append("partial:subtree_denied")

        terminal = proof.build_terminal_fact(
            self.terminal_kind, ok=bool(any_listed),
            predicate=(f"read-only {protocol.upper()} share discovery + crawl over "
                       f"{len(hosts)} host(s); {coverage['files']} files / "
                       f"{coverage['dirs']} dirs inventoried "
                       f"(coverage {'complete' if coverage['complete'] else 'partial'}; "
                       f"observed access {'yes' if any_listed else 'no'})"),
            proof_token=proof.proof_token("SHARE-LOOT", cfg.domain, ",".join(sorted(hosts)),
                                          "listed" if any_listed else "none"),
            extra={"coverage": coverage, "per_share": per_share,
                   "store_ref": ("ephemeral:discarded" if cfg.proof_only else str(store_ref)),
                   "access_mode": mode,
                   "protocol": protocol, "discovery": discovery_log,
                   **({"mount": {"mounted_any": mount_any,
                                 "local_path": bool(local_paths),
                                 "local_path_count": len(local_paths),
                                 "symlinks_skipped": symlinks_skipped,
                                 "special_skipped": special_skipped}}
                      if (mode == "mount" or local_paths) else {}),
                   # LOOT summary: PRESENCE + CATEGORY + opaque loc_ids only. No
                   # values, no raw paths -- the loot itself is in the operator store.
                   "loot": {"findings": crawler.loot_findings,
                            "by_category": crawler.loot_by_category,
                            "fetched_files": crawler.fetched_files,
                            # PRESENCE count only -- the (principal, secret) pairs are in
                            # the operator store + the in-memory capability, never here.
                            "usable_credentials": len(crawler.usable_creds),
                            "hits": crawler.loot_hits[:200]}},
        )
        art = finish_artifact(steps, gate, terminal, bool(complete), errors)
        art["_usable_creds"] = crawler.usable_creds    # engine-only (dropped by _receipt_from)
        return art

    def produced(self, ctx, finding, params, artifact) -> list:
        """S4: a usable looted credential (GPP cpassword decrypt) becomes an in-memory
        SECRET capability the engine can thread to a downstream edge (looted cred ->
        pivot). Never serialized; the receipt carries only a presence count."""
        credentials = super().produced(ctx, finding, params, artifact)
        caps = []
        for c in artifact.get("_usable_creds", []):
            if c.get("secret") and c.get("principal"):
                caps.append(Capability(state=states.S_LOOTED_CREDS, channel=CAP_PASSWORD,
                                       value=c["secret"], principal=c["principal"]))
        return caps + credentials

    @staticmethod
    def _artifact(steps, gate, terminal_fact, complete, errors) -> dict:
        return {"steps": [s.as_step() for s in steps], "gate": gate,
                "mutation": {"applied": False,
                             "rollback": {"performed": False, "verified": True, "method": None}},
                "terminal_fact": terminal_fact, "complete": complete, "errors": errors}


# ------------------------------------------------------------------- the crawler
class _Crawler:
    """Bounded, cycle-safe recursive lister. Every bound is enforced DURING
    traversal (before each network op), outcomes distinguish full/partial/denied,
    and observed access (`any_dir_listed`) is tracked separately from truncation."""

    def __init__(self, cfg, reveals=None):
        self.cfg = cfg
        self.reveals = reveals if reveals is not None else []
        self.store: dict[str, dict] = {}          # operator out-of-band map: loc_id -> {path,...,findings}
        self.files = 0
        self.dirs = 0
        self.entries = 0
        self.deadline = time.monotonic() + max(0, int(getattr(cfg, "share_crawl_deadline_s", 300)))
        self.deadline_hit = False
        self.truncated = False
        self.any_dir_listed = False
        self.shares_omitted = 0
        # S3 loot
        self.loot_findings = 0
        self.loot_by_category: dict[str, int] = {}
        self.loot_hits: list[str] = []            # opaque loc_ids with findings (receipt-safe)
        self.fetched_files = 0
        self.fetched_bytes = 0
        self.usable_creds: list[dict] = []        # S4: {principal,secret,source,loc} -- in-memory/store only

    def past_deadline(self) -> bool:
        if time.monotonic() >= self.deadline:
            self.deadline_hit = True
            return True
        return False

    def op_timeout(self, default: int) -> int:
        """Bound a single blocking op's timeout to the REMAINING wall-clock budget
        (capped by ``default``), so one slow network op cannot overrun the whole-run
        deadline (S1-review r2 #2)."""
        remaining = int(self.deadline - time.monotonic())
        return max(1, min(int(default), remaining)) if remaining > 0 else 1

    def _over_budget(self) -> bool:
        if self.past_deadline():
            return True
        if self.entries >= self.cfg.share_max_entries or self.files >= self.cfg.share_max_files:
            self.truncated = True
            return True
        return False

    def _loc(self, host, share, path, is_dir, size) -> str:
        lid = "loc:" + secrets.token_hex(8)
        self.store[lid] = {"host": host, "share": share, "path": path,
                           "is_dir": bool(is_dir), "size": int(size or 0)}
        return lid

    def _loot_file(self, reader: ShareReader, share: str, path: str, size: int, lid: str) -> None:
        """Scan a crawled FILE for loot: filename rules always; fetch + content rules
        when worthwhile and within the fetch budget + deadline. Findings-with-detail
        (possible secret context) go to the STORE entry (operator), never a receipt;
        only public category counts + the opaque loc_id surface in the receipt."""
        if not getattr(self.cfg, "loot_enabled", True):
            return
        findings = loot_rules.filename_findings(path)
        if (loot_rules.should_fetch(path, size, self.cfg.loot_max_file_bytes)
                and self.fetched_files < self.cfg.loot_max_fetch_files
                and self.fetched_bytes < self.cfg.loot_max_fetch_bytes_total
                and not self.past_deadline()):
            cap = min(self.cfg.loot_max_file_bytes,
                      self.cfg.loot_max_fetch_bytes_total - self.fetched_bytes)
            try:
                data = reader.read_file(share, path, cap)
            except Exception:
                data = b""
            self.fetched_files += 1
            self.fetched_bytes += len(data)
            location = self.store[lid]
            secret_path = f"{location['host']}/{share}/{path}"
            self.reveals.extend(loot_secrets("SHARE-LOOT", secret_path, data))
            findings += loot_rules.content_findings(data)
            # S4: extract USABLE (principal, secret) credentials (GPP cpassword decrypt).
            for cred in loot_rules.extract_credentials(path, data):
                self.reveals.append(SecretReveal("SHARE-LOOT", "password", cred.principal, cred.secret))
                self.usable_creds.append({"principal": cred.principal, "secret": cred.secret,
                                          "source": cred.source, "loc": lid})
                self.store[lid].setdefault("credentials", []).append(
                    {"principal": cred.principal, "secret": cred.secret, "source": cred.source})
        if findings:
            self.store[lid]["findings"] = [{"category": f.category, "match_type": f.match_type,
                                            "detail": f.detail} for f in findings]
            self.loot_findings += len(findings)
            self.loot_hits.append(lid)
            for f in findings:
                self.loot_by_category[f.category] = self.loot_by_category.get(f.category, 0) + 1

    def crawl_share(self, reader: ShareReader, host: str, share: str) -> dict:
        res = {"host": host, "share": share, "outcome": "listed",
               "files": 0, "dirs": 0, "bytes": 0}
        if self._over_budget():                        # budget spent BEFORE this share -> no access
            res["outcome"] = "not_crawled"
            return res
        visited: set = set()
        stack: list[tuple[str, int]] = [("", 0)]
        root_ok = False
        incomplete = False                             # a denied subtree / bound hit here
        while stack:
            if self._over_budget():
                incomplete = True
                break
            path, depth = stack.pop()
            # Cycle guard keyed on the EXACT path (NOT lower-cased): a case-SENSITIVE
            # backing FS (Linux Samba/NFS) has distinct "Admin" vs "admin" dirs that
            # lower-casing would collapse -> skipping real directories / missing loot.
            # The depth/entry/deadline caps backstop any case-variant loop on Windows.
            key = path.strip("/\\")
            if key in visited:
                continue
            visited.add(key)
            remaining = max(0, self.cfg.share_max_entries - self.entries)
            try:
                entries = reader.list_dir(share, path, remaining)
            except Exception:
                if path == "" and not root_ok:
                    res["outcome"] = "denied"          # root unreadable -> whole share denied
                    return res
                incomplete = True                      # a child subtree is denied -> partial (r1-review #3)
                continue
            if path == "":
                root_ok = True
            self.any_dir_listed = True                 # a REAL listing happened (observed access)
            if self.past_deadline():                   # the listing itself may have OVERRUN (r2 #2)
                incomplete = True
                break
            if len(entries) > remaining:               # per-dir cap overflowed -> partial (r1-review #1)
                entries = entries[:remaining]
                incomplete = True
                self.truncated = True
            for e in entries:
                if self._over_budget():
                    incomplete = True
                    break
                self.entries += 1
                child = (path.rstrip("/\\") + "/" + e.name) if path else e.name
                lid = self._loc(host, share, child, e.is_dir, e.size)
                if e.is_dir:
                    self.dirs += 1
                    res["dirs"] += 1
                    if depth + 1 <= self.cfg.share_max_depth:
                        stack.append((child, depth + 1))
                    else:
                        incomplete = True
                        self.truncated = True
                else:
                    self.files += 1
                    res["files"] += 1
                    res["bytes"] += int(e.size or 0)
                    self._loot_file(reader, share, child, e.size, lid)    # S3 loot scan
        if res["outcome"] == "listed" and incomplete:
            res["outcome"] = "partial"                 # listed something but not fully covered
        return res

    def coverage(self, per_share: list[dict], hosts_skipped: int) -> dict:
        outcomes = [p["outcome"] for p in per_share]
        incomplete_subtrees = outcomes.count("partial")
        # coverage is COMPLETE only when nothing was truncated/deadlined, no share was
        # omitted by the cap, no host was skipped, and EVERY share fully listed (a
        # denied/unreachable/not_crawled/partial share makes it incomplete).
        complete = (not self.truncated and not self.deadline_hit and self.shares_omitted == 0
                    and hosts_skipped == 0 and bool(outcomes)
                    and all(o == "listed" for o in outcomes))
        return {
            "hosts": len({p["host"] for p in per_share}),
            "shares_total": sum(1 for p in per_share if p.get("share") is not None),
            "shares_listed": outcomes.count("listed"),
            "shares_partial": incomplete_subtrees,
            "shares_denied": outcomes.count("denied"),
            "shares_unreachable": outcomes.count("unreachable"),
            "shares_privilege_required": outcomes.count("privilege_required"),
            "shares_not_crawled": outcomes.count("not_crawled"),
            "shares_omitted": self.shares_omitted,
            "hosts_skipped_deadline": hosts_skipped,
            "files": self.files, "dirs": self.dirs, "entries_visited": self.entries,
            "truncated": self.truncated, "deadline_hit": self.deadline_hit,
            "incomplete_subtrees": incomplete_subtrees,
            "complete": complete,
        }
