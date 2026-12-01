# PLAN — Gate 1: trustworthy identify+exploit of the 25 IOC techniques + `scan` UX (30NOV2026)

**Objective (acceptance):** an operator can *trust* purplesploit to **accurately identify** and
**reliably exploit** all 25 IOC techniques, driven by logical `scan` commands, with `validate` for
execution. No hops/chaining work until this gate is met — only bug fixes.

Gate closes when: (1) each of the 25 is proven to be correctly identified by discovery when present
AND not falsely claimed when absent (clean control), (2) each is executed live to a verified typed
product (or an honest, actionable failure), and (3) the tool's own `ioc` gate can report
`ioc_certified=25` honestly.

## Capability inventory (measured 30NOV2026 — basis for build-vs-reuse)

| Need | State | Evidence |
| --- | --- | --- |
| `scan` verb | **ABSENT** (all verbs under `validate`) | entrypoint.py:7-14; main.py has no verbs |
| 25 executors | **PRESENT**, `verified_recipe=True`; `ioc` gate still `open`/`ioc_certified=0` | executors/__init__.py:89-141; capabilities/ioc.py:48-58 |
| discover → pathways → copyable `validate run` cmd | **PRESENT** | discovery.py, proposals.py:174-219 |
| BloodHound ingest | **PRESENT** (`--bloodhound-zip`, `--bloodhound-rescan`) | interop/bloodhound.py, bloodhound_candidates.py |
| nmap ingest | **PARTIAL** — pre-existing nmap file → aranum pipeline; no sweep, not wired into discovery host-list | config.py:105; orchestrator.py:52-69 |
| iterative/network | **PARTIAL** — autopwn LDAP computer-enum + per-identity rescan (gated); no read-only CIDR sweep | autopwn.py:914-928 |
| local privesc SSH/WinRM | **PARTIAL** — WinRM read (HOST-FILE-SEARCH), LAPS/PTH local auth; **no SSH**, no privesc-enum engine in validation | onhost_search.py, laps.py:178 |
| `scan shares --share-dir` (pre-mounted) | **ABSENT**; building block present | mount_reader._ContainedDir; share_loot.py:325-332 |

## Two tracks

**Track A — TRUST (the gate's substance): per-technique accuracy + exploitability audit of the 25.**
The executors exist; what's unproven is end-to-end *operator trust*. For each technique: prove
discovery accuracy (positive on a seeded/real target, negative on a clean control — no false
"viable"), prove live execution to a verified product, and fix every bug found. Then the `ioc` gate
can close.

**Track B — `scan` UX (how the operator drives Track A).** Logical verb-noun commands; `validate`
stays execution. `scan` is discovery and emits the exact `validate run …` commands.

## `scan` command design (proposed)

- `purplesploit scan ad --domain D --dc-ip IP --user U --password P [--bloodhound-ingest bh.zip] [--nmap-ingest x.nmap]`
  → **thin wrapper over `discover --proposals --as-cred`**: prints the valid AD pathways from the
  current identity + a `purplesploit validate run <TECH> …` command per pathway. `--bloodhound-ingest`
  = alias of `--bloodhound-zip`; `--nmap-ingest` wires parsed nmap hosts into the discovery host-list
  (NEW, small).
- `purplesploit scan shares --output LOOT --share-dir /mnt/s1 --share-dir /mnt/s2 [--protocol smb|nfs]`
  → crawl **already-mounted** local dirs via `mount_reader._ContainedDir` (NEW flag + wiring), loot to
  `--output`. Also keep the network form (`--target`/`--protocol`) mapping to SHARE-LOOT.
- `purplesploit scan network --domain D --dc-ip IP --user U --password P [--bloodhound-ingest] [--nmap-ingest] --iterative`
  → read-only recursive network picture (LDAP computer-enum + per-host discovery) + local privesc on
  SSH/WinRM-reachable hosts (NEW; biggest piece — see open decision D1).
- `purplesploit validate run <TECH> …` → execution (EXISTS, unchanged).

## Sprint map (trust-first; each its own branch/PR, peer-reviewed)

- **S0 — operator bug fixes** (honest deps/errors + deps manifest): **DONE** (Sprint 1 merged #312;
  Sprint 1b #313 in review).
- **S1 — `scan` CLI skeleton + `scan ad`**: thin wrapper over `discover --proposals`;
  `--bloodhound-ingest` alias; `--nmap-ingest` host wiring. Fast operator win; no engine change.
- **S2 — Track A audit, batch 1 (credential-access + dumps):** SHARE-LOOT, PASSWORD-SPRAY, ASREP,
  KERBEROAST, TARGETED-KERBEROAST, PASS-THE-HASH, SAM-DUMP, LSA-DUMP, NTDS-DUMP, GMSA-READ, LAPS,
  DCSYNC. Per technique: discovery accuracy (GOAD positive + clean control) + live exploit + fixes.
- **S3 — Track A audit, batch 2 (object-control/delegation/ADCS/relay):** GENERIC-ALL,
  FORCE-CHANGE-PASSWORD, ADD-MEMBER, WRITE-DACL, GPO-ABUSE, SHADOW-CREDS, RBCD, CONSTRAINED-DELEG-PT,
  UNCONSTRAINED-DELEG, ADCS-ESC1, ADCS-ESC4, ESC8, NTLM-RELAY.
- **S4 — `scan shares --share-dir`** (pre-mounted crawl via _ContainedDir).
- **S5 — `scan network --iterative`** + local privesc (the largest new build; D1).
- **S6 — close the `ioc` gate** (ioc_certified) once A is complete; update DEPENDENCIES.md + docs.

## Open decisions (need the operator's call) — see chat

- **D1 — privesc depth for `scan network --iterative`:** on SSH/WinRM-reachable hosts, run a full
  privesc enumerator (LinPEAS/winPEAS/PrivescCheck — thorough but drops/executes tooling on the host,
  noisy) vs a bounded read-only check (quieter, less coverage)? OPSEC + footprint tradeoff.
- **D2 — audit ordering:** build `scan ad` (S1) first so you can drive the audit through the real UX,
  then run the 25-technique live audit (S2/S3) — vs audit the 25 first, UX after. (Recommend S1 first:
  small, and it is the lens for the audit.)
- **D3 — `scan ad` output shape:** thin pass-through of `discover --proposals` JSON+commands
  (recommended) vs a new human-readable ranked report.

## Methodology
Full cycle per sprint: baselines, peer-reviewed plan section, independent diff review, Phase-7
gates, Phase-8 benefit (per-technique trust is the metric for A). Live audit runs against the
authorized GOAD lab; each mutating technique proven with verified rollback or explicit retention.

---
## DIRECTION UPDATE (owner, 30NOV2026) — supersedes the `scan`-verb design above

- **No new `scan` verb.** Keep `discover` (identify) + `validate` (execute). Just **add ingest
  switches** so the functionality works: `--nmap-ingest FILE` (NEW: parse nmap → discovery host/
  service context) and `--bloodhound-ingest FILE` (operator-facing alias of `--bloodhound-zip`).
- **The gate = a two-stage per-technique audit of the 25**, done one technique at a time:
  1. **IDENTIFY:** can `discover` detect the vulnerability on GOAD? If NO → improve until YES.
  2. **PROVE:** can `validate run` validate+prove it — captured credential / account / NT hash /
     ticket / certificate / explicit escalation proof? If NO → improve until YES.
  Record identify + prove evidence per technique; the `ioc` gate closes only when all 25 pass both.
- **Privesc (later, for network/iterative work):** bounded read-only by default + `--deep-privesc`
  opt-in (LinPEAS/winPEAS/PrivescCheck).
- Hops/chaining/network-iterative deferred until the 25 pass both stages.

Audit artifacts: `docs/reviews/IOC25-AUDIT-<TECH>-<date>.md` per technique (identify result, prove
result, bugs fixed). Live against the authorized GOAD lab; mutating techniques proven with verified
rollback or explicit retention.
