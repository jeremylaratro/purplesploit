# Operator-readiness review — no-AI human driving purplesploit against GOAD (30NOV2026)

**Question answered:** can a human operator, with **no AI assistance**, drive this tool to
**find AD pathways and SMB/NFS secrets**?

**Verdict: YES for AD pathways and SMB secrets, once the environment is complete — but there is
one setup blocker and a chain of usability frictions that would stop an unaided operator cold.**
NFS secret recovery could not be exercised (GOAD exposes no NFS; the NFS path is unit-proven only).

This was a live walkthrough driving the mature surface — the `purplesploit-validate` CLI — against
the authorized GOAD lab (192.168.56.0/24; sevenkingdoms/north/essos; seed cred `vagrant`). The
interactive TUI dispatches the same CLI paths, so the CLI is both the more mature surface and the
faster path to IOC.

## What worked (evidence)

Full operator loop proven end-to-end:

1. **Read-only pathway scan.** `discover --domain essos.local --dc-ip .12 --target .23` probed
   **64 techniques → 6 confirmed-viable, 15 not-viable, 43 unknown, 3 auto-exploit-eligible**, each
   with evidence and prerequisite reasoning (e.g. `NTLM-RELAY: SMB signing not required on .23 →
   relayable`). The "unknown" entries are the forgiving-by-default model (attempt anyway), clearly
   separated from confirmed.
2. **SMB secrets — SHARE-LOOT.** Against the essos member BRAAVOS (.23): connected, enumerated 6
   shares (4 listed / 2 denied), crawled **37 files**, "observed access yes", issued a proof token.
   Loot hits = 0 there because those shares held no planted secret (BRAAVOS is a member, no SYSVOL).
   The loot engine (GPP `cpassword`, UTF‑16 passwords, categorised hits) is unit-proven.
3. **Bound proposals.** `discover --proposals --as-cred vagrant@sevenkingdoms.local` against
   KINGSLANDING (.10) produced **4 private `0600` proposals** — SAM-DUMP, SHARE-LOOT, LSA-DUMP,
   SIGNING-RELAY — each with an evidence SHA-256 and schema `purplesploit.proposal.v4`.
4. **Live hop → typed product.** Running the SAM-DUMP proposal executed against KINGSLANDING and
   recovered **NT hashes for `Administrator`, `DefaultAccount`, `Guest`** (proof token
   `ef6fc4b7…`, predicate "read local SAM account hashes from 192.168.56.10"). The products landed
   in the private store as **usable `--as-cred` selectors**, leaving the operator rescan-ready for a
   pass-the-hash pivot — i.e. a real credential-access **pathway**, and real **SMB-host secrets**.
5. **Secret hygiene holds.** The recovered NT-hash values appear **only** in the `0600` credential
   store — in **none** of the receipts or proposals. `creds add` reads the secret only from
   `/dev/tty` (never argv/stdin).

## Findings (ranked)

### BLOCKER-1 — AD dependencies are undeclared, and the missing-dependency error is disguised as a network failure
`python/pyproject.toml` declares only `pyyaml`, `click`, `dnspython` (plus `nfs`/`ai`/`dev`
extras). **impacket, certipy, ldap3, pyasn1 are not dependencies.** A plain `pip install
purplesploit` yields a tool that cannot perform any SMB/ADCS/LDAP technique.

Worse: the SMB executor's `from impacket… import SMBConnection` is inside a broad
`except Exception: rec("connect", False, f"{host}: unreachable")`
(`executors/share_loot.py:350`). So a **missing Python dependency is reported to the operator as
the target being "unreachable"**, with the real detail dropped entirely from the receipt
(`{"name":"connect","ok":false}`). An unaided operator would conclude the share is inaccessible and
chase a network ghost. This is the single biggest obstacle to no-AI operation.

Fix: declare the AD toolchain as install dependencies (or a documented `[ad]` extra), and make
executors distinguish `MissingDependencyError` (actionable: "install impacket") from a genuine
connect failure, surfacing the real reason in the receipt.

### HIGH-1 — opaque error collapsing hides the real cause across the tool
`creds add` flattens every failure (no tty, invalid value, filesystem, upsert) into
`{"errors":["credential_store_error"]}` via `except Exception` (`cli.py:476`). Reproduced: the
store upsert works perfectly in isolation; the real failure was the `/dev/tty` open under a
non-interactive shell — invisible to the operator. Same pattern as BLOCKER-1. Fix: preserve a
non-secret reason/category; reserve the blanket catch for genuinely secret-bearing exceptions.

### MED-1 — the "exact copyable command" for a proposal needs five more flags than advertised
The IOC25 gate promises `run TECHNIQUE --proposal ID`. In practice `run --proposal` demands
`--domain`, `--dc-ip`, **and** `--as-cred`, **and** the same `--output` dir that created the
proposal (else `proposal_unavailable`) — all of which the proposal already binds. An operator hits
three sequential argparse/JSON errors before the hop runs. Fix: when `--proposal` is given, default
domain/dc-ip/selector/output from the proposal; require only an override to change them.

### MED-2 — `--proposals` / `run` stdout is not pipe-clean
A human banner (`now acting as vagrant@sevenkingdoms.local [source: OPERATOR]`) is printed to
**stdout before the JSON**, so `… | jq` fails. Fix: send banners to stderr; keep stdout pure JSON.

### LOW-1 — no single documented operator environment
The effort's live runs ran purplesploit **inside a Kali container** with the toolchain present;
`install-ad-toolchain.sh` installs tools into `~/.venvs/ad-tools`, but purplesploit is installed in
neither that venv nor on Kali by default. There is no one documented "install X, then run" that
yields a working operator box. (Ties to BLOCKER-1 and the IOC-6 release-bundle goal.)

## Gaps vs the stated goal

- **NFS secrets: not demonstrable on GOAD** — no host exposes 2049/`showmount`. The NFS reader is
  unit-proven against a real `nfs-kernel-server` but has no live target in this lab. To exercise it,
  stand up an NFS export (or add one to GOAD).
- **Positive SMB loot hit not reproduced on the hosts tested** — BRAAVOS shares were empty and
  sevenkingdoms SYSVOL had no GPP `cpassword` in this instance. The SMB secret-recovery capability
  is nonetheless demonstrated by the SAM-DUMP hash recovery and the loot-engine unit tests; a
  planted share secret would confirm the crawl→extract path positively.

## The working operator recipe (what actually runs today)

```
# 0. One venv with BOTH the package and the AD toolchain (today you must assemble this yourself):
python -m venv venv && . venv/bin/activate
pip install -e purplesploit/python
pip install impacket ldap3 pyasn1 pyNfsClient certipy-ad       # <-- BLOCKER-1: not pulled in automatically
export PATH="$HOME/.local/bin:$PATH"                            # nxc/certipy/secretsdump subprocess tools
# 1. seed the private store at a REAL terminal (tty-only by design):
purplesploit-validate creds add --user vagrant --domain sevenkingdoms.local --cred-store-dir CS
# 2. read-only pathway + SMB/NFS secret scan, emit bound proposals:
purplesploit-validate discover --domain DOM --dc-ip IP --target HOST \
    --as-cred 'vagrant@sevenkingdoms.local' --cred-store-dir CS --proposals --output RUN
# 3. execute one reviewed hop (ALL of these flags are currently required — MED-1):
purplesploit-validate run TECHNIQUE --proposal ID \
    --domain DOM --dc-ip IP --as-cred SELECTOR --cred-store-dir CS --output RUN
# 4. rescan as the gained identity (products are now --as-cred selectors). Or: autopwn --execute --review-hops
```

## Bottom line

The capability is real and the safety design (tty-only secrets, `0600` store, secret-free
receipts, proof tokens, opaque loot IDs, forgiving-but-labelled viability) is sound and verified
live. But an unaided operator starting from `pip install` would be stopped by BLOCKER-1 and
misled by the disguised errors. Fixing BLOCKER-1 + HIGH-1 (dependency declaration and honest error
surfacing) and MED-1 (proposal flag defaulting) is what stands between "works for the author in a
Kali container" and "a human can pick this up and operate it unaided."
