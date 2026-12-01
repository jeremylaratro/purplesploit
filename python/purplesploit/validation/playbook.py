"""Operator playbook generator.

Take the engagement parameters ONCE (interactively or via flags) and emit a filled
"command book": ready-to-run ``purplesploit validate`` commands for discovery, the
SMB/NFS share searches, and every IOC25 technique, grouped by phase, pre-filled with
the engagement context and annotated with each technique's primary ``--target`` (whose
meaning is looked up from the authoritative ``inputs.TARGET_PARAM`` map so it is correct
by construction), the extra params an operator sometimes overrides by hand, and the
field-tested gotchas (FQDN resolution, mutating->rollback flags, the offline crack
toolchain).

Run:  ``purplesploit-playbook --domain d --dc-ip ip --user u [--password p | --hash h]``
      ``purplesploit-playbook -i``             (interactive: prompt for every field)
      ``purplesploit-playbook ... -o book.md``  (write the book to a file)

It prints commands only; it never contacts a target and never stores a secret. The
password/hash is substituted into the generated commands exactly as entered, so treat
the generated book as sensitive and keep it out of shared locations.

The authoritative path is discovery-first: run ``discover --proposals`` and copy the
``run <TECH> --proposal <ID>`` commands it prints (every param resolved from the live
environment). The per-technique commands below are the hand-driven reference/fallback.
"""
from __future__ import annotations

import argparse
import shlex
import sys
from dataclasses import dataclass, field
from typing import Optional

TOOL = "purplesploit validate"            # the execution entrypoint (== purplesploit-validate)

# Authoritative: technique -> the param that ``--target`` fills. Imported from the
# product so the book never drifts from the real contract; a frozen copy of just the
# IOC25 rows is the fallback if the import is unavailable (e.g. doc build without deps).
_FROZEN_TARGET_PARAM = {
    "SHARE-LOOT": "hosts", "PASSWORD-SPRAY": "target_host", "ASREP": "principal",
    "KERBEROAST": "principal", "TARGETED-KERBEROAST": "victim",
    "PASS-THE-HASH": "target_host", "SAM-DUMP": "target_host", "LSA-DUMP": "target_host",
    "NTDS-DUMP": "dc_host", "GMSA-READ": "dc_host", "LAPS": "target_host",
    "GENERIC-ALL": "target", "FORCE-CHANGE-PASSWORD": "victim", "ADD-MEMBER": "group",
    "WRITE-DACL": "target", "GPO-ABUSE": "gpo_guid", "SHADOW-CREDS": "account",
    "RBCD": "delegate_to", "CONSTRAINED-DELEG-PT": "target_host",
    "UNCONSTRAINED-DELEG": "victim_dc", "ADCS-ESC1": "ca_host", "ADCS-ESC4": "ca_host",
    "ESC8": "ca_host", "NTLM-RELAY": "relay_target", "DCSYNC": "dc_host",
}
try:                                       # prefer the live contract
    from .inputs import TARGET_PARAM as _LIVE_TARGET_PARAM
    TARGET_PARAM = dict(_LIVE_TARGET_PARAM)
except Exception:                          # pragma: no cover - doc build / missing deps
    TARGET_PARAM = dict(_FROZEN_TARGET_PARAM)

# target-param -> (placeholder, one-line meaning) for the --target annotation.
TARGET_HINT = {
    "principal": ("<SPN_OR_USER>", "the SPN/no-preauth account to roast"),
    "dc_host": ("<DC_FQDN_OR_IP>", "the domain controller"),
    "ca_host": ("<CA_FQDN>", "the ADCS CA host (FQDN; cert is SPN-bound)"),
    "hosts": ("<HOST1,HOST2>", "host scope to enumerate (comma-sep, or repeat --target)"),
    "target": ("<VICTIM_OBJECT>", "the AD object you hold the ACE over"),
    "target_host": ("<TARGET_HOST>", "the host to act against"),
    "delegate_to": ("<TARGET_COMPUTER$>", "the computer whose RBCD you write"),
    "victim_dc": ("<DC_TO_COERCE>", "the DC to coerce"),
    "relay_target": ("<RELAY_TARGET_HOST>", "the host to relay the coerced auth to"),
    "victim": ("<VICTIM_USER>", "the account to act on"),
    "account": ("<VICTIM_ACCOUNT>", "the account to add a key-credential to"),
    "group": ("<GROUP>", "the group to modify"),
    "gpo_guid": ("<GPO_GUID>", "the writable GPO's GUID"),
}


@dataclass
class Technique:
    name: str                             # the `run <NAME>` technique id
    title: str
    mutating: bool = False                # adds --allow-destructive --yes + a rollback note
    extra: list[tuple[str, str]] = field(default_factory=list)   # (--param key, placeholder)
    note: str = ""


# IOC25, grouped by phase. --target semantics come from TARGET_PARAM at render time;
# `extra` lists only the non-target params an operator commonly overrides by hand
# (discover --proposals fills these automatically from the environment).
CATALOG: list[tuple[str, list[Technique]]] = [
    ("1. Credential access", [
        Technique("KERBEROAST", "Kerberoast an SPN account",
                  note="roast->crack->reauth; crack needs hashcat/john + a wordlist on PATH"),
        Technique("ASREP", "AS-REP roast a no-preauth user"),
        Technique("TARGETED-KERBEROAST", "Write a SPN on a victim, roast it, clear the SPN", mutating=True),
        Technique("PASSWORD-SPRAY", "Bounded, lockout-safe spray",
                  note="supply `--spray-users-file USERS.txt --spray-password-file PW.txt` (private 0600; never echoed)"),
        Technique("PASS-THE-HASH", "Authenticate with a recovered NT hash",
                  note="pass the hash via the global `--hash LM:NT` (or `:NT`)"),
    ]),
    ("2. Credential dumping", [
        Technique("SAM-DUMP", "Local SAM dump (needs local admin on --target)"),
        Technique("LSA-DUMP", "LSA secrets dump (needs local admin on --target)"),
        Technique("NTDS-DUMP", "Full domain NTDS dump (DA-equivalent on the DC)"),
        Technique("DCSYNC", "DRSUAPI replication of secrets (needs replication rights)"),
        Technique("GMSA-READ", "Read a gMSA managed password",
                  note="authenticate AS a PrincipalsAllowedToReadPassword principal (often a machine acct via --hash)"),
        Technique("LAPS", "Read ms-Mcs-AdmPwd and log in as the local admin"),
    ]),
    ("3. Object control (ACL abuse -- mutating, auto-rollback where reversible)", [
        Technique("GENERIC-ALL", "GenericAll pivot", mutating=True,
                  extra=[("impersonate", "<administrator>"), ("pivot", "<shadow_cred|reset_password|add_member>")]),
        Technique("FORCE-CHANGE-PASSWORD", "Force-reset a victim's password", mutating=True,
                  note="IRREVERSIBLE by design -- the original password is not restored"),
        Technique("ADD-MEMBER", "Add a member to a group", mutating=True, extra=[("member", "<PRINCIPAL_TO_ADD>")]),
        Technique("WRITE-DACL", "Grant an ACE via WriteDacl", mutating=True,
                  extra=[("trustee", "<OPERATOR_PRINCIPAL>"), ("rights", "FullControl")]),
        Technique("GPO-ABUSE", "Abuse a writable GPO ACE (terminal node)", mutating=True),
        Technique("SHADOW-CREDS", "addKeyCredentialLink -> PKINIT -> NT hash", mutating=True),
    ]),
    ("4. Delegation", [
        Technique("CONSTRAINED-DELEG-PT", "S4U2self+proxy (protocol transition)", mutating=True,
                  extra=[("deleg_principal", "<DELEG_ACCOUNT>"), ("impersonate", "administrator")],
                  note="--target is the FQDN (SPN-bound); if the host can't resolve it use AD DNS or impacket -target-ip"),
        Technique("UNCONSTRAINED-DELEG", "Coerce a DC to a controlled unconstrained host, capture its TGT", mutating=True,
                  note="needs a controlled unconstrained host + coercion (PetitPotam/printerbug) + a capture listener"),
        Technique("RBCD", "Add a computer, write msDS-AllowedToActOnBehalf, S4U", mutating=True,
                  extra=[("impersonate", "administrator")],
                  note="--target is the computer being delegated to; its RBCD baseline must be empty (flush first)"),
    ]),
    ("5. ADCS (certificate services)", [
        Technique("ADCS-ESC1", "Enrollee-supplies-subject -> PKINIT as any user", mutating=True,
                  extra=[("template", "<ESC1_TEMPLATE>"), ("ca", "<CA_NAME>"), ("impersonate", "administrator")],
                  note="--target is the CA host; `ca`=CA common-name, `template`=the enrollable template"),
        Technique("ADCS-ESC4", "Writable template ACL -> make it ESC1 -> issue -> restore", mutating=True,
                  extra=[("template", "<ESC4_TEMPLATE>"), ("ca", "<CA_NAME>"), ("impersonate", "administrator")]),
        Technique("ESC8", "Coerce + relay NTLM to CA web enrollment", mutating=True,
                  note="needs coercion + an ntlmrelayx listener pointed at http://<ca>/certsrv"),
    ]),
    ("6. Relay", [
        Technique("NTLM-RELAY", "Relay coerced auth to a signing-off target", mutating=True,
                  note="the in-process listener is unreliable on a host-network box; prefer the external ntlmrelayx+coercion path"),
    ]),
]


def _auth_fragment(user: str, password: Optional[str], nthash: Optional[str]) -> str:
    frag = f"--user {shlex.quote(user)}"
    if nthash:
        return frag + f" --hash {shlex.quote(nthash)}"
    return frag + f" --password {shlex.quote(password or 'PASSWORD')}"


def _target_clause(tech_name: str) -> tuple[str, str]:
    """Return (--target fragment, annotation) for a technique, from TARGET_PARAM."""
    tp = TARGET_PARAM.get(tech_name)
    if not tp:
        return "", ""
    placeholder, meaning = TARGET_HINT.get(tp, (f"<{tp.upper()}>", tp))
    return f"--target {placeholder}", f"`--target` = {tp}: {meaning}"


def render(args) -> str:
    dom, dc, out = args.domain, args.dc_ip, args.output_dir
    dns = f"--dns-server {shlex.quote(args.dns_server)}" if args.dns_server else ""
    auth = _auth_fragment(args.user, args.password, args.hash)
    selector = args.as_cred or f"{args.user}@{dom}"
    base = f"--domain {shlex.quote(dom)} --dc-ip {shlex.quote(dc)} {auth}"
    if dns:
        base += f" {dns}"
    subst = {"TOOL": TOOL, "DOM": dom, "DC": dc, "BASE": base, "SEL": selector, "OUT": out}

    L: list[str] = []
    L.append(f"# Operator command book -- {dom} (DC {dc})")
    L.append("")
    L.append(f"- Identity: `{args.user}`  ·  auth: `{'NT hash' if args.hash else 'password'}`"
             f"  ·  proposal selector: `{selector}`")
    L.append(f"- Output root: `{out}`  ·  DNS: `{args.dns_server or '(system resolver)'}`")
    L.append("")
    L.append("**Global notes**")
    L.append("- Execution entrypoint is `purplesploit validate`; `discover` identifies, `run` executes.")
    L.append("- Toolchain on PATH (Kali, or scripts/install-ad-toolchain.sh on a non-Kali host): "
             "impacket-*, certipy-ad, nxc, bloodyAD, hashcat/john.")
    L.append("- Mutating techniques carry `--allow-destructive --yes`; the tool runs its rollback. "
             "FORCE-CHANGE-PASSWORD is irreversible by design.")
    L.append("- Kerberos ticket re-use (ADCS / CONSTRAINED-DELEG-PT / RBCD) needs the target FQDN "
             "resolvable (AD DNS or /etc/hosts); impacket accepts `-target-ip` to dial by IP with the FQDN SPN.")
    L.append("- `--output` should be an ABSOLUTE path; proposals are scoped to the `--output` dir that created them.")
    L.append("")

    # Phase 0: discovery-first (authoritative param resolution).
    L.append("## 0. Recon / discovery (read-only, run these first)")
    L.append("")
    for label, cmd in [
        ("IOC25 readiness (registration + gate status)", "{TOOL} ioc"),
        ("Discover every technique's viability from here",
         "{TOOL} discover {BASE} --output {OUT}/discover"),
        ("Discover + emit copyable run commands (authoritative param fill)",
         "{TOOL} discover {BASE} --as-cred {SEL} --proposals --scope-domain {DOM} "
         "[--bloodhound-zip BH.zip | --bloodhound-rescan] --output {OUT}/scan"),
        ("ADCS read-only inventory (vulnerable templates)",
         "{TOOL} adcs-inventory {BASE} --vulnerable --output {OUT}/adcs"),
        ("ADCS CA + published-template info",
         "{TOOL} adcs-ca-info {BASE} --output {OUT}/ca"),
    ]:
        L.append(f"### {label}")
        L.append("```\n" + cmd.format(**subst) + "\n```")
        L.append("")
    L.append("> After `--proposals`, copy the printed `... run <TECH> --proposal <ID> ...` lines: "
             "every param is resolved from the live environment, so that path never drifts.")
    L.append("")

    # Share search (SMB + NFS) -- SHARE-LOOT is the one technique with bespoke flags.
    L.append("## 1. Share search / loot (SMB + NFS)")
    L.append("")
    share_variants = [
        ("SMB crawl + loot", "--share-protocol smb",
         "crawl discovered SMB shares read-only and store loot"),
        ("NFS export crawl + loot", "--share-protocol nfs",
         "target = the NFS host; needs rpcbind/mountd reachable"),
        ("Kernel-mount crawl", "--share-protocol smb --share-access-mode mount",
         "kernel-mount discovered shares read-only then crawl (needs CAP_SYS_ADMIN)"),
    ]
    for label, flags, meaning in share_variants:
        cmd = (f"{TOOL} run SHARE-LOOT {base} --target <HOST1,HOST2> {flags} "
               f"--loot-store-dir {out}/loot --output {out}/share-loot")
        L.append(f"### SHARE-LOOT -- {label}")
        L.append("```\n" + cmd + "\n```")
        L.append(f"> {meaning}. Bound the crawl with `--share-max-depth N "
                 "--share-max-files N --share-crawl-deadline SECONDS`.")
        L.append("")
    L.append("> Operator-friendly equivalent (explicit directories): "
             "`purplesploit scan shares --output <loot_dir> --share-dir /mnt/share1 --share-dir /mnt/share2`.")
    L.append("")

    # The IOC25 technique commands.
    for phase, techs in CATALOG:
        L.append(f"## {_phase_number(phase)}")
        L.append("")
        for t in techs:
            tgt, tgt_note = _target_clause(t.name)
            parts = [TOOL, "run", t.name, base]
            if tgt:
                parts.append(tgt)
            for key, placeholder in t.extra:
                parts.append(f"--param {key}={placeholder}")
            if t.mutating:
                parts.append("--allow-destructive --yes")
            parts.append(f"--output {out}/{t.name.lower()}")
            L.append(f"### {t.name} -- {t.title}")
            L.append("```\n" + " ".join(parts) + "\n```")
            notes = [n for n in (tgt_note, t.note.format(**subst) if t.note else "") if n]
            for n in notes:
                L.append(f"> {n}")
            L.append("")

    # Chained / automatic (gated).
    L.append("## 8. Automatic / chained (gated)")
    L.append("")
    for label, cmd in [
        ("Autopwn dry-run planner (safe, no mutation)",
         "{TOOL} autopwn {BASE} --as-cred {SEL} --scope-enumerate {DOM} --output {OUT}/autopwn"),
        ("Autopwn gated execution with per-hop approval",
         "{TOOL} autopwn --execute --review-hops --allow-destructive --yes {BASE} --as-cred {SEL} "
         "--scope-enumerate {DOM} --kill-file {OUT}/STOP --output {OUT}/autopwn"),
    ]:
        L.append(f"### {label}")
        L.append("```\n" + cmd.format(**subst) + "\n```")
        L.append("")

    return "\n".join(L)


def _phase_number(phase_title: str) -> str:
    # CATALOG phases are numbered 1..6 but render after the discovery(0) and share(1)
    # sections, so shift them to 2.. for the book's heading sequence.
    try:
        n, rest = phase_title.split(".", 1)
        return f"{int(n) + 1}.{rest}"
    except (ValueError, IndexError):
        return phase_title


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        v = input(f"{label}{suffix}: ").strip()
    except EOFError:
        v = ""
    return v or default


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="purplesploit-playbook",
        description="Generate a filled operator command book for the IOC25 techniques.")
    p.add_argument("-i", "--interactive", action="store_true", help="prompt for every field")
    p.add_argument("--domain")
    p.add_argument("--dc-ip", dest="dc_ip")
    p.add_argument("--user")
    p.add_argument("--password")
    p.add_argument("--hash", help="NT hash (LM:NT or :NT); use instead of --password")
    p.add_argument("--dns-server", dest="dns_server", help="default: the DC IP")
    p.add_argument("--as-cred", dest="as_cred", help="proposal selector (default <user>@<domain>)")
    p.add_argument("--output-dir", dest="output_dir", default="/tmp/engagement")
    p.add_argument("-o", "--output-file", dest="output_file", help="write the book here (else stdout)")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.interactive or not (args.domain and args.dc_ip and args.user):
        print("purplesploit playbook -- enter engagement parameters:", file=sys.stderr)
        args.domain = args.domain or _prompt("Domain (e.g. corp.example.local)")
        args.dc_ip = args.dc_ip or _prompt("DC IP")
        args.user = args.user or _prompt("Operator user")
        if not (args.password or args.hash):
            h = _prompt("NT hash (blank to use a password instead)")
            if h:
                args.hash = h
            else:
                args.password = _prompt("Password")
        args.dns_server = args.dns_server or _prompt("DNS server", args.dc_ip)
        args.output_dir = _prompt("Output root dir", args.output_dir)
    if not (args.domain and args.dc_ip and args.user):
        print("error: domain, dc-ip and user are required", file=sys.stderr)
        return 2
    args.dns_server = args.dns_server or args.dc_ip
    book = render(args)
    if args.output_file:
        with open(args.output_file, "w", encoding="utf-8") as fh:
            fh.write(book + "\n")
        print(f"wrote command book -> {args.output_file}", file=sys.stderr)
    else:
        print(book)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
