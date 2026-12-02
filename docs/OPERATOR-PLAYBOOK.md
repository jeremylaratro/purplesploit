# Operator playbook — the interactive command book

**Goal:** enter the engagement parameters **once** and get back a filled, copy-paste
"command book" of `purplesploit validate` commands — discovery, the SMB/NFS share
searches, and every one of the 25 top (IOC25) techniques — each pre-filled with your
domain / DC / identity / output paths and annotated with the one thing you still have
to supply (the `--target`) and the field gotchas.

This is a reference for the generator `purplesploit-playbook`. For the deep,
per-technique write-ups see the `*-OPERATOR.md` docs beside this one (e.g.
`ADCS-ESC4-OPERATOR.md`, `PASSWORD-SPRAY-OPERATOR.md`); for the dependency/toolchain
contract see `DEPENDENCIES.md`; and for how the commands present results, progress,
and errors (readable on a terminal, JSON when piped), see
`CLI-OUTPUT-AND-FEEDBACK.md`.

---

## 1. Generate a book

Interactive — it prompts for every field (password/hash is read, never shown back):

```
purplesploit-playbook -i
```

Flag-driven — good for scripting or re-generating after a credential pivot:

```
purplesploit-playbook \
  --domain essos.local --dc-ip 192.168.56.12 \
  --user daenerys.targaryen --password 'ReallyLongPass1234!' \
  --output-dir /srv/loot/essos \
  -o /srv/loot/essos/command-book.md
```

Pass a recovered NT hash instead of a password with `--hash LM:NT` (or `:NT`). Omit
`-o` to print to stdout. `--dns-server` defaults to the DC IP; `--as-cred` sets the
proposal selector (defaults to `<user>@<domain>`).

> **The generated book contains your password/hash in cleartext** (it is substituted
> into the commands). Treat it as sensitive: write it under your engagement loot dir
> (e.g. `/srv/loot/<engagement>/`), not a shared path, and delete it when done.

### Parameters

| Flag | Meaning |
| --- | --- |
| `--domain` | AD domain (e.g. `essos.local`) |
| `--dc-ip` | domain controller IP |
| `--user` | your current identity |
| `--password` / `--hash` | secret to authenticate with (hash = pass-the-hash) |
| `--dns-server` | DNS for Kerberos target-host resolution (default: `--dc-ip`) |
| `--as-cred` | proposal selector for `discover --proposals` |
| `--output-dir` | absolute loot/output root; every command’s `--output` hangs off it |
| `-o/--output-file` | write the book to a file (else stdout) |

---

## 2. How to use the book

The book is ordered the way an engagement runs. **Always start with section 0.**

### Section 0 — Recon / discovery (read-only, authoritative)

Run `discover --proposals` first. It inspects the live environment (optionally a
BloodHound ingest) and **prints ready-to-run `run <TECH> --proposal <ID>` commands with
every parameter already resolved**. That is the authoritative path — prefer those
printed commands over hand-filling. The per-technique commands in later sections are the
hand-driven reference for when you already know the target and want to go straight at it.

```
purplesploit validate discover --domain … --dc-ip … --user … --password … \
  --as-cred <user>@<domain> --proposals --scope-domain <domain> \
  [--bloodhound-zip BH.zip | --bloodhound-rescan] --output <out>/scan
```

### Sections 1–7 — the techniques

Each technique block is a complete `run` command plus a `>` note telling you what
`--target` means for that technique and any extra params. You fill the `<PLACEHOLDER>`
tokens:

- **`--target`** is filled from the tool’s own `inputs.TARGET_PARAM` contract, so its
  meaning is always right for that technique. Examples: for `KERBEROAST` it is the
  SPN/account to roast; for `DCSYNC`/`NTDS-DUMP` it is the DC; for every ADCS ESC it is
  the CA host; for `SHARE-LOOT` it is the host scope to enumerate.
- **Extra `--param key=<…>`** appear only where an operator commonly overrides the
  discovery default (e.g. `WRITE-DACL` `trustee`/`rights`, `ADD-MEMBER` `member`,
  `ADCS-ESC1` `template`/`ca`). Leave them to `discover --proposals` if unsure.

### Section 8 — Automatic / chained

`autopwn` first as a safe dry-run planner, then the gated execution form with per-hop
approval and a kill-file. (Chaining beyond single techniques is out of scope for the
Gate-1 trust bar; use it only once you trust the individual techniques.)

---

## 3. Share search (SMB + NFS)

`SHARE-LOOT` is the share crawler/looter. The book emits three variants:

| Variant | Flags | Needs |
| --- | --- | --- |
| SMB crawl | `--share-protocol smb` | SMB reachable |
| NFS crawl | `--share-protocol nfs` | `--target` = NFS host; rpcbind/mountd reachable |
| Kernel-mount crawl | `--share-protocol smb --share-access-mode mount` | `CAP_SYS_ADMIN` |

`--target` is the host scope (comma-separated, or repeat `--target`). Loot is written
under `--loot-store-dir`. Bound a big crawl with `--share-max-depth N
--share-max-files N --share-crawl-deadline SECONDS`.

Operator-friendly equivalent for shares you have already mounted locally:

```
purplesploit scan shares --output <loot_dir> --share-dir /mnt/share1 --share-dir /mnt/share2
```

---

## 4. Field gotchas (baked into the book’s notes)

- **Toolchain on PATH.** Kali ships it; on a non-Kali host run
  `scripts/install-ad-toolchain.sh` (installs + shims `impacket-*`, `certipy-ad`, `nxc`,
  `bloodyAD`, `hashcat`/`john`). See `DEPENDENCIES.md`.
- **Mutating techniques** carry `--allow-destructive --yes`; the tool performs and
  verifies its rollback. **`FORCE-CHANGE-PASSWORD` is irreversible by design** — it does
  not restore the victim’s original password.
- **Kerberos ticket re-use** (ADCS, `CONSTRAINED-DELEG-PT`, `RBCD`) dials the target by
  its SPN **FQDN**, so the operator host must resolve that FQDN (AD DNS in
  `/etc/resolv.conf`, or `/etc/hosts`). impacket tools accept `-target-ip` to connect by
  IP while keeping the Kerberos name.
- **Offline cracking** (`KERBEROAST` / `ASREP` / `TARGETED-KERBEROAST`) needs a working
  `hashcat` (GPU/CPU OpenCL) or `john`, plus a wordlist. On a headless host `john` is the
  reliable CPU fallback.
- **`--output` absolute.** Proposals are scoped to the `--output` dir that produced them;
  a relative path breaks ticket/cert re-use that runs with a changed working directory.

---

## 5. Worked example

```
# 1. generate the book for this engagement
purplesploit-playbook --domain essos.local --dc-ip 192.168.56.12 \
  --user daenerys.targaryen --password 'ReallyLongPass1234!' \
  --output-dir /srv/loot/essos -o /srv/loot/essos/command-book.md

# 2. open the book, run section 0's discover --proposals, copy the printed run lines
# 3. for a known target, go straight at it from the technique section, e.g.:
purplesploit validate run DCSYNC --domain essos.local --dc-ip 192.168.56.12 \
  --user daenerys.targaryen --password 'ReallyLongPass1234!' \
  --dns-server 192.168.56.12 --target 192.168.56.12 --output /srv/loot/essos/dcsync
```
