"""Private, public-field-only handoff from a read-only scan to one reviewed run."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
from pathlib import Path

from . import discovery
from .credential_store import CredentialStore
from .executors import get_executor
from .identity import CredentialScopeError, resolve_credential
from .probes import probe_finding
from .inputs import PUBLIC_ENTITY

_ID = re.compile(r"^[0-9a-f]{20}$")


class ProposalError(ValueError):
    """A fixed-code error safe for a public CLI response."""


def _public_context(cfg) -> dict:
    return {
        "kdc_host": cfg.kdc_host,
        "dns_server": cfg.dns_server,
        "host_aliases": {raw: data["host_id"]
                         for raw, data in (cfg.host_aliases or {}).items()},
    }


def _share_options(cfg, technique: str) -> dict:
    """Bind the complete operator-selected SHARE-LOOT crawl contract."""
    if technique != "SHARE-LOOT":
        return {}
    return {
        "access_mode": cfg.share_access_mode,
        "max_shares": cfg.share_max_shares,
        "max_depth": cfg.share_max_depth,
        "max_entries": cfg.share_max_entries,
        "max_files": cfg.share_max_files,
        "crawl_deadline": cfg.share_crawl_deadline_s,
        "loot_enabled": cfg.loot_enabled,
        "loot_store_dir": cfg.loot_store_dir,
    }


def _private_inputs(cfg, technique: str) -> dict:
    if technique != "PASSWORD-SPRAY":
        return {}
    out = {}
    for key in ("spray_users_file", "spray_password_file"):
        value = getattr(cfg, key)
        if not value:
            raise ProposalError("proposal_private_input_unavailable")
        try:
            info = Path(value).lstat()
        except OSError:
            raise ProposalError("proposal_private_input_unavailable") from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ProposalError("proposal_private_input_unsafe")
        out[key] = {"path": str(value), "dev": info.st_dev, "ino": info.st_ino,
                    "size": info.st_size, "mtime_ns": info.st_mtime_ns,
                    "ctime_ns": info.st_ctime_ns}
    return out


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _digest(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def _stable_selector(cfg, selector: str) -> str:
    """Bind a reviewed proposal to the selected store slot when possible.

    A principal selector can become ambiguous after an earlier proposal
    collects another auth type for the same account (for example password plus
    NT hash). Credential-store upserts retain order, so the current numeric
    slot remains stable while later credentials are appended. The proposal's
    existing principal/domain checks still fail closed if that slot changes.

    Tests and programmatic callers may offer proposals without a credential
    store; retain their explicit selector in that case.
    """
    try:
        store = CredentialStore.from_config(cfg)
        selected = resolve_credential(store, selector)
        return str(next(index for index, entry in enumerate(store.load())
                        if entry == selected))
    except (CredentialScopeError, OSError, ValueError, StopIteration):
        return selector


def _path(output_dir: Path, proposal_id: str) -> Path:
    if not _ID.fullmatch(proposal_id):
        raise ProposalError("invalid_proposal_id")
    return output_dir / "proposals" / f"{proposal_id}.json"


def offer(ctx, verdicts, *, selector: str, hosts: list[str],
          cleanup_selector: str | None = None,
          params: dict[str, dict[str, str]] | None = None,
          findings=None) -> list[dict]:
    """Offer only determined, complete, verified candidates from the scan."""
    if not selector:
        raise ProposalError("proposal_requires_stored_identity")
    selector = _stable_selector(ctx.config, selector)
    params = params or {}
    if any(key not in PUBLIC_ENTITY or not isinstance(value, str)
           for bound in params.values() for key, value in bound.items()):
        raise ProposalError("proposal_requires_public_selectors")
    findings = (findings if findings is not None else
                discovery.candidate_findings(ctx.config, hosts, params=params))
    if len(findings) != len(verdicts):
        raise ProposalError("proposal_scan_mismatch")
    out = []
    for finding, verdict in zip(findings, verdicts):
        bound = dict(getattr(finding, "_overrides", {}) or {})
        if any(key not in PUBLIC_ENTITY or not isinstance(value, str)
               for key, value in bound.items()):
            raise ProposalError("proposal_requires_public_selectors")
        if not (
            verdict.viable
            and not verdict.unknown
            and verdict.implemented
            and verdict.verified_recipe
            and not verdict.missing_params
        ):
            continue
        if (ctx.config.retain_access and getattr(verdict, "mutating", False)
                and not get_executor(finding.technique).retention_supported):
            continue
        # The generic relay probe can see either transport. A reviewed run
        # must bind one mode so SMB evidence cannot authorize an LDAP write.
        if finding.technique == "NTLM-RELAY":
            scope = {host.rstrip(".").casefold() for host in hosts if host}
            if (bound.get("mode") not in {"smb_sam", "ldap_rbcd"}
                    or bound.get("relay_target", "").rstrip(".").casefold()
                    != finding.host.rstrip(".").casefold()
                    or bound.get("victim_dc", "").rstrip(".").casefold()
                    not in scope):
                continue
        requires_cleanup = (finding.technique == "RBCD" or
                            finding.technique == "NTLM-RELAY" and
                            bound.get("mode") == "ldap_rbcd")
        if requires_cleanup and not (
                cleanup_selector and ctx.config.cleanup_username
                and ctx.config.cleanup_domain == ctx.config.domain):
            continue
        # Do not persist probe evidence or secret file contents. The private
        # proposal may carry operator-owned spray file paths; its printed
        # command never exposes those paths.
        body = {
            "schema": "purplesploit.proposal.v4",
            "domain": ctx.config.domain,
            "dc_ip": ctx.config.dc_ip,
            "principal": ctx.config.username,
            "selector": selector,
            "technique": finding.technique,
            "host": finding.host,
            "params": bound,
            "share_protocol": ctx.config.share_protocol,
            "share_options": _share_options(ctx.config, finding.technique),
            "retain_access": ctx.config.retain_access,
            "public_context": _public_context(ctx.config),
            "private_inputs": _private_inputs(ctx.config, finding.technique),
            "evidence_sha256": _digest(verdict.evidence),
        }
        if requires_cleanup:
            body["cleanup_selector"] = cleanup_selector
            body["cleanup_principal"] = ctx.config.cleanup_username
            body["cleanup_domain"] = ctx.config.cleanup_domain
        proposal_id = _digest(body)[:20]
        path = _path(ctx.config.output_dir, proposal_id)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = path.parent.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o077:
            raise ProposalError("proposal_store_unsafe")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            existing = load(ctx.config.output_dir, proposal_id)
            if existing != body:
                raise ProposalError("proposal_collision")
        else:
            with os.fdopen(fd, "w") as stream:
                stream.write(_canonical(body) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        argv = [
                "purplesploit",
                "validate",
                "run",
                finding.technique,
                "--domain",
                ctx.config.domain,
                "--dc-ip",
                ctx.config.dc_ip,
                "--output",
                str(ctx.config.output_dir),
                "--as-cred",
                selector,
                "--proposal",
                proposal_id,
                "--share-protocol",
                ctx.config.share_protocol,
            ]
        if ctx.config.cred_store_file:
            argv.extend(["--cred-store-file", str(ctx.config.cred_store_file)])
        elif ctx.config.cred_store_dir:
            argv.extend(["--cred-store-dir", str(ctx.config.cred_store_dir)])
        if ctx.config.retain_access:
            argv.append("--retain-access")
        if finding.technique == "SHARE-LOOT":
            options = body["share_options"]
            for key, flag in (("access_mode", "--share-access-mode"),
                              ("max_shares", "--share-max-shares"),
                              ("max_depth", "--share-max-depth"),
                              ("max_entries", "--share-max-entries"),
                              ("max_files", "--share-max-files"),
                              ("crawl_deadline", "--share-crawl-deadline")):
                argv.extend([flag, str(options[key])])
            if not options["loot_enabled"]:
                argv.append("--no-loot")
            if options["loot_store_dir"]:
                argv.extend(["--loot-store-dir", str(options["loot_store_dir"])])
        if requires_cleanup:
            argv.extend(["--cleanup-as-cred", cleanup_selector])
        if ctx.config.kdc_host:
            argv.extend(["--kdc-host", ctx.config.kdc_host])
        if ctx.config.dns_server:
            argv.extend(["--dns-server", ctx.config.dns_server])
        for raw, host_id in sorted(_public_context(ctx.config)["host_aliases"].items()):
            argv.extend(["--host-alias", f"{raw}={host_id}"])
        command = shlex.join(argv)
        out.append(
            {
                "id": proposal_id,
                "technique": finding.technique,
                "host": finding.host,
                "selectors": bound,
                "command": command,
            }
        )
    return out


def load(output_dir: Path, proposal_id: str) -> dict:
    path = _path(output_dir, proposal_id)
    try:
        directory = path.parent.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o077:
            raise ProposalError("proposal_store_unsafe")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
            os.close(fd)
            raise ProposalError("proposal_store_unsafe")
        if meta.st_size > 8192:
            os.close(fd)
            raise ProposalError("proposal_store_unsafe")
        with os.fdopen(fd) as stream:
            body = json.load(stream)
    except ProposalError:
        raise
    except (OSError, ValueError, TypeError):
        raise ProposalError("proposal_unavailable") from None
    if not isinstance(body, dict) or _digest(body)[:20] != proposal_id:
        raise ProposalError("proposal_invalid")
    return body


def accept(ctx, *, proposal_id: str, selector: str, technique: str):
    """Recreate the scan binding and fail closed on identity/evidence drift."""
    body = load(ctx.config.output_dir, proposal_id)
    params = body.get("params")
    requires_cleanup = (technique == "RBCD" or
                        technique == "NTLM-RELAY" and
                        isinstance(params, dict) and params.get("mode") == "ldap_rbcd")
    if (
        body.get("schema") != "purplesploit.proposal.v4"
        or body.get("domain") != ctx.config.domain
        or body.get("dc_ip") != ctx.config.dc_ip
        or body.get("principal") != ctx.config.username
        or body.get("selector") != selector
        or body.get("share_protocol") != ctx.config.share_protocol
        or body.get("share_options") != _share_options(ctx.config, technique)
        or body.get("retain_access") is not ctx.config.retain_access
        or body.get("public_context") != _public_context(ctx.config)
        or body.get("private_inputs") != _private_inputs(ctx.config, technique)
        or requires_cleanup and (
            not body.get("cleanup_selector")
            or body.get("cleanup_principal") != ctx.config.cleanup_username
            or body.get("cleanup_domain") != ctx.config.cleanup_domain)
        or body.get("technique") != technique
        or not isinstance(body.get("host"), str)
        or not isinstance(body.get("params"), dict)
        or any(key not in PUBLIC_ENTITY or not isinstance(value, str)
               for key, value in body["params"].items())
    ):
        raise ProposalError("proposal_context_changed")
    finding = discovery.candidate_findings(
        ctx.config, [body["host"]], params={technique: body["params"]})
    matching = next((item for item in finding if item.technique == technique), None)
    if matching is None or matching.host != body["host"]:
        raise ProposalError("proposal_binding_changed")
    matching.entity.update({key: value for key, value in body["params"].items()
                            if key in PUBLIC_ENTITY})
    edge = get_executor(technique)
    if (not edge.verified_recipe_for(edge._params(ctx, matching))
            or discovery._missing_required(ctx, edge, matching)):
        raise ProposalError("proposal_recipe_unavailable")
    probe = probe_finding(discovery._probe_ctx(ctx, discovery._PROBE_TIMEOUT_CAP), matching)
    if (
        probe is None
        or not probe.viable
        or probe.unknown
        or _digest(probe.evidence) != body.get("evidence_sha256")
    ):
        raise ProposalError("proposal_stale")
    return matching
