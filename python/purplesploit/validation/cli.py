"""Individual dispatch, automatic composition, or the enumeration pipeline.

Legacy invocations without a subcommand continue to select ``pipeline``.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from dataclasses import replace
from pathlib import Path
from typing import Optional

from .config import ValidationConfig
from .credential_store import CredentialStore
from .identity import (credential_scope, CredentialScopeError,
                       resolve_credential, derive_config)
from .orchestrator import (ValidationOrchestrator, ConfirmationProvider, Choice,
                           AutoConfirm)
from .executors import is_implemented, get_executor, IMPLEMENTED
from .executors.base import (AuthorizedLabProvider, ExecutorContext, SubprocessRunner,
                             ValidationPlan, SecretReveal)
from .inputs import finding_from_inputs, InputError
from .proposals import ProposalError, accept as accept_proposal, load as load_proposal
from .engine import da_in_minutes, default_edges
from . import states, proof
from . import render
from .orchestrator import ValidationOutcome
from .reveal_sink import reveal_to_terminal, set_insecure


_EXAMPLES = """\
examples:
  # readiness of the 25 top (IOC25) techniques
  purplesploit-validate ioc

  # discover viable techniques from a credential (read-only) and emit run commands
  purplesploit-validate discover --domain corp.local --dc-ip 10.0.0.10 \\
      --user alice --password '***' --as-cred alice@corp.local --proposals \\
      --scope-domain corp.local --output ./run

  # run (validate) one technique; --target means the technique's primary object
  purplesploit-validate run KERBEROAST --domain corp.local --dc-ip 10.0.0.10 \\
      --user alice --password '***' --target svc_sql --output ./run

  # manage the private credential store
  purplesploit-validate creds list --output ./run
  purplesploit-validate creds add --user alice --domain corp.local --output ./run

tip: add --json to any command for the raw receipt (the default when piped);
     see `purplesploit-validate <command> --help` for a command's options.
"""

_RUN_EPILOG = """\
example:
  purplesploit-validate run KERBEROAST --domain corp.local --dc-ip 10.0.0.10 \\
      --user alice --password '***' --target svc_sql --output ./run

  --target is the technique's primary object (SPN for KERBEROAST, the DC for
  DCSYNC, the CA host for ADCS, ...). Mutating techniques also need
  --allow-destructive --yes. Add --json for the raw proof receipt.
"""

_DISCOVER_EPILOG = """\
example:
  # read-only viability of every technique + ready-to-run proposals
  purplesploit-validate discover --domain corp.local --dc-ip 10.0.0.10 \\
      --user alice --password '***' --as-cred alice@corp.local --proposals \\
      --scope-domain corp.local --output ./run

  Discovery is read-only. The printed table lists each technique as viable (OK),
  unknown (?), or not viable; --proposals also writes copyable `run ... --proposal`
  lines (see them with --json).
"""

_AUTOPWN_EPILOG = """\
example:
  # safe dry-run planner (default)
  purplesploit-validate autopwn --domain corp.local --dc-ip 10.0.0.10 \\
      --user alice --password '***' --scope-enumerate corp.local --output ./run

  # gated execution (requires ALL of --execute --yes --allow-destructive and a
  # scope fence: --scope / --scope-domain / --scope-enumerate)
  purplesploit-validate autopwn --execute --yes --allow-destructive \\
      --scope-enumerate corp.local --domain corp.local --dc-ip 10.0.0.10 \\
      --user alice --password '***' --kill-file ./run/STOP --output ./run
"""

_CREDS_EPILOG = """\
example:
  purplesploit-validate creds list --output ./run
  purplesploit-validate creds add --user alice --domain corp.local --output ./run

  The secret is read from the terminal only (never argv). With no controlling
  terminal (CI/automation) you may opt in to UNSAFE argv exposure:
  purplesploit-validate creds add --user alice --domain corp.local \\
      --insecure --secret '***' --output ./run
  (--insecure also lets `creds list --show-flag` reveal to stdout when there is
  no terminal; stored values are never written to a receipt/log either way.)
"""


def _add_format_flags(p: argparse.ArgumentParser) -> None:
    """Add --json / --human output overrides. Default (auto) is human on a TTY,
    JSON when piped -- so scripts and tests (non-TTY) get unchanged JSON."""
    p.add_argument("--json", dest="output_format", action="store_const", const="json",
                   help="print the raw JSON receipt (default when output is piped)")
    p.add_argument("--human", dest="output_format", action="store_const", const="human",
                   help="print a readable summary (default on a terminal)")
    p.set_defaults(output_format="auto")


def _display_reveals(executor, artifact):
    """CLI-only channel; neither the artifact nor reveals enter a report."""
    reveals = executor.revealed_secrets(artifact)
    if reveals:
        reveal_to_terminal(reveals)


class InteractivePrompt(ConfirmationProvider):
    """Prompt the operator per issue: validate? and override any parameter."""

    def __init__(self, stream=sys.stdin, out=sys.stdout):
        self.stream = stream
        self.out = out

    def _ask(self, prompt: str) -> str:
        self.out.write(prompt)
        self.out.flush()
        return (self.stream.readline() or "").strip()

    def confirm(self, plan: ValidationPlan) -> Choice:
        tag = "" if is_implemented(plan.technique) else " [STUB - not wired]"
        verified = "verified" if plan.verified_recipe else "UNVERIFIED recipe"
        self.out.write(f"\n=== {plan.technique} ({plan.technique_class}){tag} ===\n")
        self.out.write(f"  finding : {plan.finding_summary}\n")
        self.out.write(f"  target  : {plan.target}\n")
        self.out.write(f"  recipe  : {verified}; mutating={plan.mutating}; "
                       f"terminal={plan.terminal_kind}\n")
        for step in plan.steps_preview:
            self.out.write(f"    - {step}\n")
        ans = self._ask(f"Validate {plan.technique}? [y/N] ").lower()
        if ans not in ("y", "yes"):
            return Choice(validate=False)
        overrides: dict = {}
        for pv in plan.params.values():
            spec = pv.spec
            warn = f"  (warn: {pv.warning})" if pv.warning else ""
            new = self._ask(f"  {spec.name} [{pv.value}] ({spec.description}){warn}\n"
                            f"    override (enter to keep): ")
            if new:
                overrides[spec.name] = new
        return Choice(validate=True, overrides=overrides)


def _read_key(path: Optional[str]) -> Optional[str]:
    """Read a signing key from a file (so it never appears in argv / ps / a
    preview). The file holds the bare hex key (whitespace stripped)."""
    if not path:
        return None
    return Path(path).read_text().strip() or None


def build_config(args: argparse.Namespace) -> ValidationConfig:
    host_aliases: dict = {}
    if args.host_alias:
        for item in args.host_alias:
            raw, _, hid = item.partition("=")
            if raw and hid:
                host_aliases[raw] = {"host_id": hid}
    planner = getattr(args, "command", None) == "autopwn"
    kwargs = dict(
        forge_key=None if planner else _read_key(getattr(args, "forge_key_file", None)),
        forge_key_kind=getattr(args, "forge_key_kind", None),
        forge_key_nt=None if planner else _read_key(getattr(args, "forge_key_nt_file", None)),
        ca_pfx_path=None if planner else getattr(args, "ca_pfx_file", None),
        domain=args.domain, dc_ip=args.dc_ip,
        kdc_host=getattr(args, "kdc_host", None),
        dns_server=getattr(args, "dns_server", None),
        username=args.user, password=args.password,
        nt_hash=args.hash, aes_key=args.aes_key,
        extra_targets=list(args.target or []),
        output_dir=Path(args.output),
        aranum_bin=args.aranum_bin,
        nmap_input=Path(args.nmap) if args.nmap else None,
        findings_json=Path(args.findings_json) if args.findings_json else None,
        score_proof_cmd=shlex.split(args.score_proof) if args.score_proof else None,
        proof_truth=Path(args.proof_truth) if args.proof_truth else None,
        host_aliases=host_aliases,
        authorized=not args.unauthorized,
        auto_confirm=args.yes,
        tool_timeout_s=args.timeout,
        allow_destructive=args.allow_destructive,
        retain_access=getattr(args, "retain_access", False),
        proof_only=getattr(args, "proof_only", False),
        show_flag=getattr(args, "show_flag", False),
        cred_store_dir=getattr(args, "cred_store_dir", None),
        cred_store_file=getattr(args, "cred_store_file", None),
        collect_creds=not getattr(args, "no_collect_creds", False),
        spray_users_file=getattr(args, "spray_users_file", None),
        spray_password_file=getattr(args, "spray_password_file", None),
    )
    # SHARE-LOOT knobs: pass through ONLY when the operator set them, so the
    # ValidationConfig defaults stay the single source of truth otherwise.
    sl_map = {"share_protocol": "share_protocol", "share_access_mode": "share_access_mode",
              "share_mount_sudo": "share_mount_sudo", "share_smb_vers": "share_smb_vers",
              "share_mount_opts": "share_mount_opts", "share_local_paths": "share_local_paths",
              "loot_store_dir": "loot_store_dir", "share_max_shares": "share_max_shares",
              "share_max_depth": "share_max_depth", "share_max_entries": "share_max_entries",
              "share_max_files": "share_max_files", "share_crawl_deadline": "share_crawl_deadline_s"}
    for arg_name, cfg_name in sl_map.items():
        val = getattr(args, arg_name, None)
        if val is not None:
            kwargs[cfg_name] = val
    if getattr(args, "no_loot", False):
        kwargs["loot_enabled"] = False
    config = ValidationConfig(**kwargs)
    cleanup_selector = getattr(args, "cleanup_as_cred", None)
    if cleanup_selector:
        credential = resolve_credential(CredentialStore.from_config(config), cleanup_selector)
        if credential["secret_type"] == "ccache":
            raise CredentialScopeError("cleanup_cred_requires_password_or_key")
        cleanup = derive_config(config, credential)
        config = replace(config, cleanup_username=cleanup.username,
                         cleanup_domain=cleanup.domain,
                         cleanup_password=cleanup.password,
                         cleanup_nt_hash=cleanup.nt_hash,
                         cleanup_aes_key=cleanup.aes_key)
    return config


def build_inventory_config(args: argparse.Namespace) -> ValidationConfig:
    """Keep the read-only inventory command free of unrelated attack flags."""
    return ValidationConfig(
        domain=args.domain, dc_ip=args.dc_ip, username=args.user,
        password=args.password, nt_hash=args.hash, output_dir=Path(args.output),
        cred_store_dir=args.cred_store_dir, cred_store_file=args.cred_store_file,
        authorized=not args.unauthorized, tool_timeout_s=args.timeout)


class DispatchParser(argparse.ArgumentParser):
    def parse_args(self, args=None, namespace=None):
        args = list(sys.argv[1:] if args is None else args)
        # Move an explicit subcommand ahead of shared options. Skip option values
        # so a password/target equal to "run" cannot change the selected mode.
        i = 0
        while i < len(args):
            token = args[i]
            if token in {"pipeline", "run", "chain", "discover", "autopwn",
                         "adcs-inventory", "adcs-pki-inventory", "adcs-ca-info",
                         "creds", "ioc"}:
                args.insert(0, args.pop(i))
                break
            if not token.startswith("-"):
                args.insert(0, "pipeline")
                break
            option = token.split("=", 1)[0]
            i += 1 if "=" in token or option in self._switches else 2
        else:
            if args not in (["--help"], ["-h"]):
                args.insert(0, "pipeline")
        return super().parse_args(args, namespace)


def build_parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False)
    p = shared
    p.add_argument("--domain", required=True)
    p.add_argument("--dc-ip", required=True)
    p.add_argument("--kdc-host", help="KDC address for Kerberos operations (defaults to --dc-ip)")
    p.add_argument("--dns-server", help="DNS server for Kerberos target-host resolution")
    p.add_argument("--user")
    p.add_argument("--password")
    p.add_argument("--hash", help="NTLM hash (LM:NT or :NT)")
    p.add_argument("--aes-key")
    p.add_argument("--spray-users-file", help="private 0600 file with up to 25 account names")
    p.add_argument("--spray-password-file", help="private 0600 file with one candidate password")
    p.add_argument("--target", action="append", help="extra target host (repeatable)")
    p.add_argument("--output", default="./validation-run")
    p.add_argument("--cred-store-dir", help="private credential store directory (default <output>/cred-store)")
    p.add_argument("--cred-store-file", help="explicit private credential store file path")
    p.add_argument("--no-collect-creds", action="store_true", help="disable recovered credential collection")
    p.add_argument("--as-cred", metavar="SELECTOR",
                   help="act as a stored credential: principal, principal@domain, or zero-based store index")
    p.add_argument("--cleanup-as-cred", metavar="SELECTOR",
                   help="use a separate stored password/hash/key for verified "
                        "CERTIFRIED, RBCD, or NTLM-RELAY LDAP cleanup; never used for attack steps")
    p.add_argument("--aranum-bin", default="aranum")
    p.add_argument("--nmap", help="nmap output file for 'aranum run -i'")
    p.add_argument("--findings-json", help="pre-existing aranum findings.json (skip enum)")
    p.add_argument("--score-proof", help="argv to run adlab.score_proof, e.g. "
                                         "'python3 -m adlab.score_proof'")
    p.add_argument("--proof-truth", help="adlab.plan003.proof-truth.v1 facet JSON")
    p.add_argument("--host-alias", action="append",
                   help="RAW=HOSTID identity mapping for scoring (repeatable), "
                        "e.g. 10.0.0.10=example-dc")
    p.add_argument("--unauthorized", action="store_true",
                   help="mark the engagement NOT authorized (gates deny -> fail closed)")
    p.add_argument("--yes", action="store_true",
                   help="accept recommended defaults non-interactively "
                        "(implemented, verified recipes only)")
    p.add_argument("--allow-destructive", action="store_true",
                   help="pre-authorize destructive (irreversible/code-exec) ops "
                        "for a NON-INTERACTIVE (--yes) run; has NO effect on an "
                        "interactive run (which always gets the press-yes prompt "
                        "instead). Still prints a loud warning per op -- never a "
                        "silent bypass.")
    p.add_argument("--retain-access", action="store_true",
                   help="preserve a proved access path for later use when the "
                        "technique supports retention; cleanup remains the default")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--show-flag", action="store_true",
                   help="reveal recovered secrets on /dev/tty only; refuse without "
                        "an interactive terminal (never included in receipts)")
    p.add_argument("--insecure", action="store_true",
                   help="operator opt-in to UNSAFE secret I/O: let --show-flag print "
                        "to stdout when there is no controlling terminal, and let "
                        "'creds add --secret' take the secret on argv. Loudly warned; "
                        "secrets are still never written to a receipt/log.")
    # T4 ticket forging: the signing key is a SECRET -- supplied via a FILE (never
    # argv/preview). krbtgt key (Golden/Diamond/Sapphire) or service key (Silver).
    p.add_argument("--forge-key-file", help="file holding the hex signing key "
                   "(krbtgt/service) for ticket forging")
    p.add_argument("--forge-key-kind", choices=["aes", "nt"], default="aes",
                   help="how to pass the forge key to ticketer (default aes)")
    p.add_argument("--forge-key-nt-file", help="file holding the krbtgt NT hash "
                   "(Sapphire needs both AES and NT)")
    p.add_argument("--ca-pfx-file", help="operator-owned CA private-key PFX for GOLDEN-CERT; kept out of receipts")
    # SHARE-LOOT (SMB/NFS share discovery + crawl + loot). Defaults track the
    # ValidationConfig defaults; omitted flags leave those untouched.
    sl = p.add_argument_group("SHARE-LOOT (share discovery + loot)")
    sl.add_argument("--share-protocol", choices=["smb", "nfs"],
                    help="share transport (default smb)")
    sl.add_argument("--share-access-mode", choices=["crawl", "mount"],
                    help="crawl=programmatic reads (default); mount=kernel RO mount "
                         "with contained crawl (sudo -n mount/umount when non-root)")
    sl.add_argument("--share-mount-sudo", choices=["auto", "always", "never"],
                    help="elevate ONLY the mount/umount syscall via 'sudo -n' in mount mode "
                         "(auto=wrap iff non-root, default; always; never)")
    sl.add_argument("--share-smb-vers", metavar="DIALECT",
                    help="SMB dialect for mount mode (default 3.0)")
    sl.add_argument("--share-mount-opts", metavar="OPTS",
                    help="extra comma-separated -o mount options appended to the RO mount")
    sl.add_argument("--share-local-path", metavar="MOUNTPOINT", action="append",
                    dest="share_local_paths",
                    help="crawl an already-mounted share at this absolute mountpoint instead "
                         "of mounting (operator owns the mount; it is never un/mounted). "
                         "Repeatable: pass once per mountpoint; each is crawled independently")
    sl.add_argument("--loot-store-dir", help="operator out-of-band store for the "
                    "raw path map + recovered values (default <output>/loot-store, 0600)")
    sl.add_argument("--no-loot", action="store_true",
                    help="disable the loot content search (inventory only)")
    sl.add_argument("--share-max-shares", type=int, help="max shares per host (default 64)")
    sl.add_argument("--share-max-depth", type=int, help="max crawl depth (default 12)")
    sl.add_argument("--share-max-entries", type=int, help="max dir entries per run (default 50000)")
    sl.add_argument("--share-max-files", type=int, help="max files inventoried (default 20000)")
    sl.add_argument("--share-crawl-deadline", type=int,
                    help="whole-run crawl wall-clock deadline in seconds (default 300)")
    _add_format_flags(shared)
    root = DispatchParser(
        prog="purplesploit-validate",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="purplesploit validation engine — discover and prove Active "
                    "Directory attack techniques.\n"
                    "Output is a readable summary on a terminal and JSON when piped "
                    "(force with --json / --human); long runs show live progress.",
        epilog=_EXAMPLES)
    root._switches = {o for action in shared._actions if action.nargs == 0
                      for o in action.option_strings} | {"-h", "--help"}
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("pipeline", parents=[shared], help="enumerate and validate findings")
    run = commands.add_parser("run", parents=[shared], help="dispatch one technique",
                              formatter_class=argparse.RawDescriptionHelpFormatter,
                              epilog=_RUN_EPILOG)
    run.add_argument("technique", choices=sorted(IMPLEMENTED), type=str.upper)
    run.add_argument("--param", action="append", default=[], metavar="KEY=VALUE")
    run.add_argument("--proposal", metavar="ID",
                     help="accept a stored scan proposal after a fresh prerequisite check")
    discover = commands.add_parser("discover", parents=[shared],
                                   formatter_class=argparse.RawDescriptionHelpFormatter,
                                   epilog=_DISCOVER_EPILOG,
                                   help="probe EVERY technique from the creds+scope; report "
                                        "viability (read-only), optionally auto-exploit the eligible set")
    discover.add_argument("--exploit", action="store_true",
                          help="auto-exploit the eligible techniques (verified + viable + complete + "
                               "non-mutating unless --allow-destructive); discovery alone is read-only")
    discover.add_argument("--proposals", action="store_true",
                          help="save reviewable, copyable run commands for viable verified candidates; "
                               "requires --as-cred and a private output directory")
    discover.add_argument("--param", action="append", default=[], metavar="TECHNIQUE.KEY=VALUE",
                          help="bind a public technique selector for this scan (repeatable)")
    discover.add_argument("--scope-domain", help="explicit AD domain fence for BloodHound collection")
    discover.add_argument("--bloodhound-zip", metavar="ZIP",
                          help="read an operator-supplied BloodHound archive for scoped ACL targets")
    discover.add_argument("--bloodhound-rescan", action="store_true",
                          help="collect fresh DC-only ACL/group data for this reviewed scan")
    inventory = commands.add_parser(
        "adcs-inventory",
        help="read-only Certipy CA/template inventory; save normalized JSON")
    inventory.add_argument("--domain", required=True)
    inventory.add_argument("--dc-ip", required=True)
    inventory.add_argument("--user")
    inventory.add_argument("--password")
    inventory.add_argument("--hash")
    inventory.add_argument("--as-cred", metavar="SELECTOR")
    inventory.add_argument("--output", default="./validation-run")
    inventory.add_argument("--cred-store-dir")
    inventory.add_argument("--cred-store-file")
    inventory.add_argument("--unauthorized", action="store_true")
    inventory.add_argument("--timeout", type=int, default=300)
    inventory.add_argument("--vulnerable", action="store_true",
                           help="show only Certipy's vulnerable CA/templates")
    pki_inventory = commands.add_parser(
        "adcs-pki-inventory",
        help="read-only forest PKI Configuration object inventory")
    pki_inventory.add_argument("--domain", required=True)
    pki_inventory.add_argument("--dc-ip", required=True)
    pki_inventory.add_argument("--user")
    pki_inventory.add_argument("--password")
    pki_inventory.add_argument("--hash")
    pki_inventory.add_argument("--as-cred", metavar="SELECTOR")
    pki_inventory.add_argument("--output", default="./validation-run")
    pki_inventory.add_argument("--cred-store-dir")
    pki_inventory.add_argument("--cred-store-file")
    pki_inventory.add_argument("--unauthorized", action="store_true")
    pki_inventory.add_argument("--timeout", type=int, default=300)
    ca_info = commands.add_parser(
        "adcs-ca-info",
        help="read-only forest Enrollment Services CA and published-template information")
    ca_info.add_argument("--domain", required=True)
    ca_info.add_argument("--dc-ip", required=True)
    ca_info.add_argument("--user")
    ca_info.add_argument("--password")
    ca_info.add_argument("--hash")
    ca_info.add_argument("--as-cred", metavar="SELECTOR")
    ca_info.add_argument("--output", default="./validation-run")
    ca_info.add_argument("--cred-store-dir")
    ca_info.add_argument("--cred-store-file")
    ca_info.add_argument("--unauthorized", action="store_true")
    ca_info.add_argument("--timeout", type=int, default=300)
    _add_format_flags(inventory)
    _add_format_flags(pki_inventory)
    _add_format_flags(ca_info)
    # Permit --execute to fail with the Phase 4b error even without auth/scope.
    import copy
    planner_shared = copy.deepcopy(shared)
    for action in planner_shared._actions:
        if action.dest in ("domain", "dc_ip"):
            action.required = False
    autopwn = commands.add_parser("autopwn", parents=[planner_shared],
                                  formatter_class=argparse.RawDescriptionHelpFormatter,
                                  epilog=_AUTOPWN_EPILOG,
                                  help="fenced autopwn: non-secret dry-run planner (default) "
                                       "or the gated execution loop (--execute)")
    autopwn.add_argument("--execute", action="store_true",
                         help="run the EXECUTION loop (auto-executes mutating AD techniques). "
                              "Requires ALL of --yes --allow-destructive and a scope fence, "
                              "PLUS a typed risk acceptance (or --dangerous). Dry-run otherwise.")
    autopwn.add_argument("--review-hops", action="store_true",
                         help="after each scan, show a public proposed path and "
                              "require yes/skip/stop before each technique; rescan after "
                              "each verified identity gain")
    autopwn.add_argument("--proof-only", action="store_true",
                         help="roll back proved writes and keep gained credentials and "
                              "share loot in temporary private stores only for this "
                              "execution; permits multi-hop chaining")
    autopwn.add_argument("--dangerous", action="store_true",
                         help="bypass ONLY the interactive risk-acceptance prompt (for "
                              "non-interactive --execute runs); never bypasses the flag/scope gate")
    autopwn.add_argument("--scope", action="append", default=[], metavar="HOST,...")
    autopwn.add_argument("--scope-domain", action="append", default=[], metavar="DOMAIN,...")
    autopwn.add_argument("--scope-enumerate", action="append", default=[], metavar="DOMAIN",
                         help="materialize computer hosts via an explicitly fenced DC")
    autopwn.add_argument("--goal", default=states.S_DA)
    autopwn.add_argument("--kill-file")
    autopwn.add_argument("--max-hops", type=int, default=1000,
                         help="maximum candidate expansions, including skipped candidates")
    autopwn.add_argument("--max-time", type=float, default=300)
    autopwn.add_argument("--bloodhound-zip", metavar="ZIP",
                         help="local BloodHound collector archive for advisory DA path ranking "
                              "in --execute mode; runtime probes still decide viability")
    autopwn.add_argument("--bloodhound-rescan", action="store_true",
                         help="collect DC-only BloodHound ACL/group data as each authenticated "
                              "identity in --execute mode; this is the default without "
                              "--bloodhound-zip (temporary archives are removed)")
    autopwn.add_argument("--no-bloodhound-rescan", action="store_true",
                         help="skip automatic per-identity BloodHound collection in "
                              "--execute mode (use when the collector is unavailable)")
    autopwn.add_argument("--param", action="append", default=[], metavar="TECH.KEY=VALUE",
                         help="public per-technique selectors; never executed")
    autopwn.add_argument("--prefer-technique", action="append", default=[],
                         metavar="TECHNIQUE",
                         help="try this discovered technique first under each identity; "
                              "repeat for priority order (does not bypass probes or scope)")
    chain = commands.add_parser("chain", parents=[shared], help="compose a capability path")
    chain.add_argument("--goal", default=states.S_DA)
    chain.add_argument("--allow-crack", action="store_true")
    chain.add_argument("--map", action="append", default=[], metavar="TECH=TARGET")
    chain.add_argument("--param", action="append", default=[], metavar="TECH.KEY=VALUE",
                       help="per-edge parameters, e.g. WRITE-DACL.trustee=operator")
    creds = commands.add_parser("creds", help="add, list, export, or clear the private credential store",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=_CREDS_EPILOG)
    # Store commands need no target or authentication. Accept store/display
    # options on either side of the list/clear subcommand.
    def store_options(parser, suppress=False):
        default = argparse.SUPPRESS if suppress else None
        parser.add_argument("--output", default=argparse.SUPPRESS if suppress else "./validation-run")
        parser.add_argument("--cred-store-dir", default=default)
        parser.add_argument("--cred-store-file", default=default)
        parser.add_argument("--show-flag", action="store_true",
                            default=argparse.SUPPRESS if suppress else False,
                            help="reveal stored values on /dev/tty only")
        parser.add_argument("--insecure", action="store_true",
                            default=argparse.SUPPRESS if suppress else False,
                            help="opt-in to UNSAFE secret I/O: 'add --secret' on "
                                 "argv (no /dev/tty) and 'list --show-flag' to stdout")
        _add_format_flags(parser)
    store_options(creds)
    actions = creds.add_subparsers(dest="creds_action", required=True)
    store_options(actions.add_parser("list", help="show credential metadata"), suppress=True)
    store_options(actions.add_parser("clear", help="wipe stored credentials"), suppress=True)
    add = actions.add_parser("add", help="prompt on the terminal for a starting credential")
    store_options(add, suppress=True)
    add.add_argument("--domain", required=True)
    add.add_argument("--user", required=True)
    add.add_argument("--type", choices=["password", "nthash"], default="password")
    add.add_argument("--secret", help="(requires --insecure) supply the secret on "
                     "argv instead of the /dev/tty prompt; works with no controlling "
                     "terminal, but is visible in shell history / ps")
    export = actions.add_parser("export", help="write a retained PFX/cache to a new private file")
    store_options(export, suppress=True)
    export.add_argument("index", type=int, help="zero-based credential index from creds list")
    export.add_argument("--file", required=True, help="new output file; existing paths are refused")
    ioc_p = commands.add_parser("ioc", help="show the fixed 25-technique IOC inventory and honest readiness")
    _add_format_flags(ioc_p)
    return root


def _pairs(items):
    result = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key or not value:
            raise InputError("invalid_assignment")
        result[key] = value
    return result


def _score_exit(score):
    if score.get("scored"):
        return {"proved": 0, "not-proved": 1, "inconclusive": 2}.get(
            score.get("result", {}).get("verdict"), 2)
    return 0


# OP-2 (30NOV2026): credential-store failures report a FIXED, enumerated, non-secret
# reason instead of a single opaque code. The raw exception is never emitted (it can
# carry a password or a filesystem path), preserving the deliberate secret-safety guard;
# only a category from this closed set is serialized.
_CRED_REASONS = frozenset({
    "no_terminal", "invalid_identity", "invalid_value", "store_corrupt",
    "invalid_index", "not_exportable", "destination_exists", "store_io", "unexpected",
    "secret_requires_insecure",
})
_CRED_VALUEERROR_REASON = {
    "credential_identity_invalid": "invalid_identity",
    "credential_domain_invalid": "invalid_identity",
    "credential_value_invalid": "invalid_value",
    "credential_index_invalid": "invalid_index",
    "credential_not_file": "not_exportable",
    "credential_material_invalid": "invalid_value",
}


class _CredError(Exception):
    """Internal: carries a pre-classified, non-secret reason category."""
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _classify_cred_error(exc: BaseException) -> str:
    """Map any credential-command failure to ONE fixed non-secret category.
    Never inspects/returns the exception's message or path."""
    import json as _json
    if isinstance(exc, _CredError):
        return exc.reason if exc.reason in _CRED_REASONS else "unexpected"
    if isinstance(exc, _json.JSONDecodeError):
        return "store_corrupt"
    if isinstance(exc, ValueError):
        code = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
        return _CRED_VALUEERROR_REASON.get(code, "invalid_value")
    if isinstance(exc, OSError):
        return "store_io"
    return "unexpected"


def _prompt_secret(prompt: str) -> str:
    """Read a secret with echo OFF, interactively only.

    Tries the controlling terminal (``/dev/tty``) first -- it works regardless of
    how stdin/stdout are redirected. When ``/dev/tty`` is not openable (a su'd
    session, some terminal emulators, tmux, or a container, where the device may be
    absent or not writable), fall back to an INTERACTIVE stdin tty: ``getpass``
    still disables echo via termios on stdin. A NON-tty stdin (pipe/file) is
    refused -- a secret must never be read from redirected input, where shell
    history or captured output could expose it. Raises ``_CredError('no_terminal')``
    only when there is genuinely no interactive terminal.
    """
    import getpass
    try:
        with open("/dev/tty", "r+") as terminal:
            return getpass.getpass(prompt, stream=terminal)
    except OSError:
        if not sys.stdin.isatty():
            raise _CredError("no_terminal")
        return getpass.getpass(prompt)


def _creds(args) -> int:
    args.output_dir = Path(args.output)
    try:
        store = CredentialStore.from_config(args)   # inside the guard (OP-2): a bad store path/corrupt file classifies, not crashes
        if args.creds_action == "add":
            import re
            from .executors.base import Credential, CAP_PASSWORD, CAP_NT_HASH
            from . import states
            principal, domain = args.user.strip(), args.domain.strip().lower()
            if (not principal or not domain or not principal.isprintable()
                    or len(principal) > 256 or any(x in principal for x in "\\/@")):
                raise ValueError("credential_identity_invalid")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", domain):
                raise ValueError("credential_domain_invalid")
            insecure = getattr(args, "insecure", False)
            supplied = getattr(args, "secret", None)
            if supplied is not None and not insecure:
                # Refuse an argv secret unless the operator explicitly opted in.
                raise _CredError("secret_requires_insecure")
            if insecure and supplied is not None:
                # Operator opt-in: take the secret from argv. No /dev/tty needed, so
                # this works with no controlling terminal (CI/automation) -- warned.
                sys.stderr.write("\n⚠  --insecure: credential secret taken from argv "
                                 "(visible in shell history / ps) — operator-requested  ⚠\n")
                secret = supplied
            else:
                # Default (safe): read with echo off from an interactive terminal
                # only. _prompt_secret prefers /dev/tty, else an interactive stdin
                # tty, and refuses a redirected (non-tty) stdin. Use --insecure
                # --secret to supply the value with no terminal at all.
                secret = _prompt_secret(f"{args.type} for {principal}@{domain}: ")
            if not secret or (args.type == "nthash" and not re.fullmatch(
                    r"(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}", secret)):
                raise ValueError("credential_value_invalid")
            store.upsert([Credential(
                state=states.S0_USER_CREDS,
                channel=CAP_PASSWORD if args.type == "password" else CAP_NT_HASH,
                value=secret, principal=principal, domain=domain,
                is_machine=principal.endswith("$"), secret_type=args.type,
                source_technique="OPERATOR")])
            report = {"added": True, "principal": principal,
                      "domain": domain, "secret_type": args.type}
        elif args.creds_action == "clear":
            store.clear()
            report = {"cleared": True}
        elif args.creds_action == "export":
            try:
                report = store.export_file(args.index, Path(args.file))
            except FileExistsError:                 # export-destination collision only (O_EXCL)
                raise _CredError("destination_exists")
        else:
            report = store.list()
            if args.show_flag:
                kinds = {"nthash": "nt_hash", "aeskey": "aes_key",
                         "ccache": "ccache_base64", "pfx": "pfx_base64"}
                reveals = [SecretReveal(entry["source_technique"],
                                        kinds.get(entry["secret_type"], entry["secret_type"]),
                                        entry["principal"], entry["value"])
                           for entry in store.load()]
                if reveals:
                    reveal_to_terminal(reveals)
    except Exception as exc:
        # JSON/parser/filesystem exceptions can contain secret values or paths, so
        # the raw exception is NEVER emitted. Only a fixed, non-secret category is.
        reason = _classify_cred_error(exc)
        if reason not in _CRED_REASONS:          # belt-and-braces: never serialize an unvetted string
            reason = "unexpected"
        render.emit_error({"errors": ["credential_store_error"], "reason": reason}, args)
        return 2
    render.emit(report, args, command="creds")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Operator opt-in: allow --show-flag reveals to fall back to stdout when there
    # is no controlling terminal (the credential store stays receipt-safe either way).
    set_insecure(getattr(args, "insecure", False))
    if args.command == "ioc":
        from purplesploit.capabilities.ioc import ioc25_status
        render.emit(ioc25_status(), args, command="ioc")
        return 0
    if args.command == "creds":
        return _creds(args)
    if args.command == "discover" and args.proposals:
        if args.exploit:
            parser.error("--proposals is read-only and conflicts with --exploit")
        if not args.as_cred:
            parser.error("--proposals requires --as-cred")
    if args.command == "discover" and (args.bloodhound_zip or args.bloodhound_rescan):
        if not args.proposals or not args.scope_domain:
            parser.error("BloodHound discovery requires --proposals and --scope-domain")
        if args.bloodhound_zip and args.bloodhound_rescan:
            parser.error("--bloodhound-zip and --bloodhound-rescan conflict")
        if args.scope_domain.rstrip(".").casefold() != args.domain.rstrip(".").casefold():
            parser.error("BloodHound scope domain must match --domain")
    if args.command == "discover" and args.param:
        from .inputs import PUBLIC_ENTITY
        try:
            scoped = _pairs(args.param)
            for key in scoped:
                tech, sep, param = key.partition(".")
                if not sep or tech.upper() not in IMPLEMENTED or param not in PUBLIC_ENTITY:
                    raise InputError("discover_parameter_must_be_public_technique_selector")
        except InputError as exc:
            parser.error(str(exc))
    if args.command == "run" and args.proposal:
        if args.target or args.param:
            parser.error("--proposal binds the target and parameters; omit --target/--param")
        if not args.as_cred:
            parser.error("--proposal requires --as-cred")
        try:
            saved = load_proposal(Path(args.output), args.proposal)
            if saved.get("technique") != args.technique:
                raise ProposalError("proposal_context_changed")
            private = saved.get("private_inputs")
            if private and args.technique == "PASSWORD-SPRAY":
                if (not isinstance(private, dict)
                        or set(private) != {"spray_users_file", "spray_password_file"}):
                    raise ProposalError("proposal_context_changed")
                for key, value in private.items():
                    if not isinstance(value, dict) or not isinstance(value.get("path"), str):
                        raise ProposalError("proposal_context_changed")
                    value = value["path"]
                    supplied = getattr(args, key)
                    if supplied is not None and supplied != value:
                        raise ProposalError("proposal_context_changed")
                    setattr(args, key, value)
        except ProposalError as exc:
            render.emit_error({"errors": [str(exc)]}, args)
            return 2
    if getattr(args, "cleanup_as_cred", None) and (args.command not in {"run", "chain", "autopwn", "discover"}
                                 or (args.command == "discover" and not args.proposals)
                                 or (args.command == "run" and args.technique not in
                                     {"CERTIFRIED", "NTLM-RELAY", "RBCD", "GENERIC-ALL"})
                                 or (args.command == "autopwn" and not args.execute)):
        parser.error("--cleanup-as-cred is for reviewed discover --proposals, "
                     "CERTIFRIED/NTLM-RELAY/RBCD/GENERIC-ALL run, "
                     "chain, or autopwn --execute")
    if args.command == "autopwn":
        if args.proof_only and args.retain_access:
            parser.error("--proof-only and --retain-access conflict")
        if args.proof_only and args.no_collect_creds:
            parser.error("--proof-only already uses a temporary credential store; "
                         "--no-collect-creds would prevent credential chaining")
        if args.bloodhound_rescan and args.no_bloodhound_rescan:
            parser.error("--bloodhound-rescan and --no-bloodhound-rescan conflict")
        if args.review_hops and not args.execute:
            parser.error("--review-hops requires autopwn --execute")
        if args.review_hops and not sys.stdin.isatty():
            parser.error("--review-hops requires an interactive terminal")
        # Phase 4b execution gate: enforce ALL of --execute --yes
        # --allow-destructive and a scope fence BEFORE build_config (which reads
        # files) or any identity re-scope. --dangerous bypasses ONLY the later
        # interactive acceptance, never this gate.
        if args.execute:
            has_fence = bool(args.scope or args.scope_domain or args.scope_enumerate)
            missing = [name for name, present in (
                ("--yes", args.yes), ("--allow-destructive", args.allow_destructive),
                ("--scope", has_fence)) if not present]
            if missing:
                parser.error("autopwn --execute requires " + ", ".join(missing)
                             + " (a scope fence is --scope / --scope-domain / --scope-enumerate)")
        elif (args.bloodhound_zip or args.bloodhound_rescan
              or args.no_bloodhound_rescan or args.as_cred or args.retain_access
              or args.proof_only):
            parser.error("BloodHound options, --as-cred, --retain-access, and "
                         "--proof-only require autopwn --execute")
        if not args.domain or not args.dc_ip:
            parser.error("autopwn requires --domain and --dc-ip")
        if args.forge_key_file or args.forge_key_nt_file or args.ca_pfx_file or args.show_flag:
            parser.error("autopwn secret-file reads and reveal are disabled")
        try:
            scoped = {}
            for key, value in _pairs(args.param).items():
                tech, sep, param = key.partition('.')
                if not sep or not param:
                    raise InputError("invalid_parameter")
                scoped.setdefault(tech.upper(), {})[param] = value
            if args.execute:
                from .autopwn import execute
                rescan = args.bloodhound_rescan or (
                    not args.no_bloodhound_rescan and not args.bloodhound_zip)
                report = render.with_progress("autopwn — executing attack path", lambda: execute(
                                 build_config(args), scope=args.scope,
                                 scope_domain=args.scope_domain, scope_enumerate=args.scope_enumerate,
                                 goal=args.goal, max_hops=args.max_hops, max_time=args.max_time,
                                 kill_file=args.kill_file, params=scoped, dangerous=args.dangerous,
                                 bloodhound_source=args.bloodhound_zip,
                                 bloodhound_rescan=rescan,
                                 prefer_techniques=args.prefer_technique,
                                 start_selector=args.as_cred,
                                 review_hops=args.review_hops))
                status = 2 if report["status"] in (
                    "acceptance_declined", "execution_failed",
                    "start_credential_unavailable") else 0
            else:
                from .autopwn import plan
                report = render.with_progress("autopwn — planning", lambda: plan(
                              build_config(args), scope=args.scope, scope_domain=args.scope_domain,
                              scope_enumerate=args.scope_enumerate, goal=args.goal,
                              max_hops=args.max_hops, max_time=args.max_time, kill_file=args.kill_file,
                              params=scoped))
                status = 2 if report["status"] in ("empty_scope", "planning_failed") else 0
                if report["status"] == "empty_scope":
                    print("empty in-scope set; planning halted (no implicit targets)", file=sys.stderr)
        except Exception:
            report, status = {"errors": ["planner_input_or_audit_error"]}, 2
        render.emit(report, args, command="autopwn")
        return status
    try:
        config = (build_inventory_config(args) if args.command in
                  {"adcs-inventory", "adcs-pki-inventory", "adcs-ca-info"}
                  else build_config(args))
    except CredentialScopeError as exc:
        render.emit_error({"errors": [str(exc)]}, args)
        return 2
    if args.as_cred is not None:
        try:
            with credential_scope(config, args.as_cred) as (active, credential):
                # Only public identity metadata goes to the live banner.
                identity = f"{active.username}@{active.domain}"
                source = credential["source_technique"]
                print(f"now acting as {identity} [source: {source}]",
                      file=sys.stderr if args.command in
                      {"adcs-inventory", "adcs-pki-inventory", "adcs-ca-info"} else sys.stdout)
                return _dispatch(args, active)
        except CredentialScopeError as exc:
            render.emit_error({"errors": [str(exc)]}, args)
            return 2
    return _dispatch(args, config)


def _dispatch(args: argparse.Namespace, config: ValidationConfig) -> int:
    if config.service_auth_host and args.command in {
            "pipeline", "chain", "adcs-ca-info", "adcs-pki-inventory", "adcs-inventory"}:
        render.emit_error({"errors": ["service_ticket_unsupported_for_command"]}, args)
        return 2
    if args.command == "adcs-ca-info":
        from .adcs_ca_info import run_ca_info
        ctx = ExecutorContext(
            config, SubprocessRunner(default_timeout=config.tool_timeout_s),
            AuthorizedLabProvider(config.authorized), config.output_dir)
        report = render.with_progress("ADCS CA info", lambda: run_ca_info(ctx))
        try:
            proof.write_receipt(report, config.output_dir / "adcs-ca-info.json")
        except OSError:
            report = {"schema": "purplesploit.adcs-ca-info.v1",
                      "status": "inconclusive", "reason": "output_error"}
        render.emit(report, args, command="adcs-ca-info")
        return 0 if report["status"] == "complete" else 2
    if args.command == "adcs-pki-inventory":
        from .adcs_pki_inventory import run_pki_inventory
        ctx = ExecutorContext(
            config, SubprocessRunner(default_timeout=config.tool_timeout_s),
            AuthorizedLabProvider(config.authorized), config.output_dir)
        report = render.with_progress("ADCS PKI inventory", lambda: run_pki_inventory(ctx))
        try:
            proof.write_receipt(report, config.output_dir / "adcs-pki-inventory.json")
        except OSError:
            report = {"schema": "purplesploit.adcs-pki-inventory.v1",
                      "status": "inconclusive", "reason": "output_error"}
        render.emit(report, args, command="adcs-pki-inventory")
        return 0 if report["status"] == "complete" else 2
    if args.command == "adcs-inventory":
        from .adcs_inventory import run_inventory
        ctx = ExecutorContext(
            config, SubprocessRunner(default_timeout=config.tool_timeout_s),
            AuthorizedLabProvider(config.authorized), config.output_dir)
        report = render.with_progress("ADCS inventory", lambda: run_inventory(ctx, vulnerable_only=args.vulnerable))
        try:
            proof.write_receipt(report, config.output_dir / "adcs-inventory.json")
        except OSError:
            report = {"schema": "purplesploit.adcs-inventory.v1",
                      "status": "inconclusive", "reason": "output_error"}
        render.emit(report, args, command="adcs-inventory")
        return 0 if report["status"] == "complete" else 2
    confirmer = AutoConfirm() if args.yes else InteractivePrompt()
    orch = ValidationOrchestrator(config, confirmer=confirmer)
    if config.collect_creds:
        store = CredentialStore.from_config(config)

        def collect(capabilities):
            try:
                store.upsert(capabilities)
            except Exception as exc:
                # Store errors stay private; they must not change proof output.
                orch.context._private_errors.append(str(exc))

        orch.context.on_capabilities = collect
    if config.show_flag:
        orch.context.on_artifact = _display_reveals
    receipt_path = None
    try:
        if args.command == "pipeline":
            report = render.with_progress("pipeline — enumerate + validate", lambda: orch.run())
            status = _score_exit(report.get("score", {}))
        elif args.command == "discover":
            scoped = {}
            for key, value in _pairs(args.param).items():
                tech, _, param = key.partition(".")
                scoped.setdefault(tech.upper(), {})[param] = value
            report = render.with_progress("discover — probing techniques", lambda: orch.discover(
                                   list(args.target or []), exploit=args.exploit,
                                   allow_destructive=args.allow_destructive,
                                   proposal_selector=args.as_cred if args.proposals else None,
                                   cleanup_selector=args.cleanup_as_cred if args.proposals else None,
                                   bloodhound_source=args.bloodhound_zip,
                                   bloodhound_rescan=args.bloodhound_rescan,
                                   scope_domain=args.scope_domain,
                                   **({"params": scoped} if scoped else {})))
            status = (_score_exit(report.get("score", {})) if report.get("exploited")
                      else 0)   # read-only discovery always exits 0; exploit exits on the score

        elif args.command == "run":
            if len(args.target or []) > 1:
                raise InputError("one_target_required")
            edge = get_executor(args.technique)
            params = _pairs(args.param)
            if args.proposal:
                finding = accept_proposal(orch.context, proposal_id=args.proposal,
                                          selector=args.as_cred, technique=args.technique)
            else:
                finding = finding_from_inputs(orch.context, edge,
                                              (args.target or [None])[0], params)
            report = render.with_progress(f"run {edge.technique}",
                                          lambda: edge.run(orch.context, finding, params))
            path = proof.write_receipt(report, config.output_dir / "receipts" / (edge.technique + ".json"))
            receipt_path = str(path)
            score = orch.score([ValidationOutcome(edge.technique, finding.finding_id, path, report)])
            status = _score_exit(score) if score.get("scored") else (0 if report.get("complete") else 1)
        else:
            if not states.is_state(args.goal):
                raise InputError("unknown_goal")
            targets = {key.upper(): value for key, value in _pairs(args.map).items()}
            scoped = {}
            for key, value in _pairs(args.param).items():
                tech, sep, param = key.partition(".")
                if not sep or not param:
                    raise InputError("expected_technique_parameter")
                scoped.setdefault(tech.upper(), {})[param] = value
            if (set(targets) | set(scoped)) - IMPLEMENTED:
                raise InputError("unknown_technique")
            # Validate all requested bindings BEFORE any mutation. Unmapped edges
            # have no finding; DCSYNC gets an explicit DC binding by default.
            bindings = {}
            for edge in default_edges():
                if edge.technique in targets or edge.technique in scoped or edge.technique == "DCSYNC":
                    bindings[edge.technique] = finding_from_inputs(
                        orch.context, edge, targets.get(edge.technique), scoped.get(edge.technique))
            chain = da_in_minutes(orch.context, lambda edge: bindings.get(edge.technique),
                                  goal=args.goal, allow_crack=args.allow_crack,
                                  allow_destructive=args.allow_destructive)
            report = chain.to_dict()
            config.output_dir.mkdir(parents=True, exist_ok=True)
            (config.output_dir / "chain-report.json").write_text(json.dumps(report, indent=2) + "\n")
            status = 0 if chain.reached else 1
    except (InputError, ProposalError) as exc:
        # InputError messages are constructed only from fixed codes/spec names.
        report, status = {"errors": [str(exc)]}, 2
    except Exception as exc:
        orch.context._private_errors.append(str(exc))
        report, status = {"errors": ["dispatch_error"]}, 2
    render.emit(report, args, command=args.command, receipt_path=receipt_path)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
