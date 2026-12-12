# Goal-completion evidence — original 6-item UX/integration goal (re-verified 12DEC2026)

Re-verification of the original 6-item goal against the **current shipped state** (`main` @
`2587a58`, **v8.5.0**), with concrete file:line + runtime evidence captured this session. This
supersedes/augments `GOAL-COMPLETION-EVIDENCE-08DEC2026.md` by pinning each item to evidence
reproduced against the live code rather than citing earlier releases.

Reproduce the runtime evidence from `python/` with:
`env -u PYTHONPYCACHEPREFIX python -B -m purplesploit.validation.cli <args>`

---

## Item 1 — MANSPIDER integration for network-share crawling — ✅
- **Code:** `python/purplesploit/registry/adapters/_secrets_scan_manspider.py` (MANSPIDER SMB
  share-crawl engine) + `registry/adapters/secrets_scan.py` (`SecretsScanProvider`).
- **Live in the unified registry:** `build_full_registry()` exposes `validation/SECRETS-SCAN`
  with `metadata.transports == ['local_path', 'winrm', 'ssh', 'manspider']` — the `manspider`
  transport is the network-share crawler. Verified by instantiating the full registry (149
  capabilities) and reading the spec.
- **Tests:** `tests/unit/registry/test_secrets_scan_manspider.py` → **47 passed**.
- **Operator doc:** `docs/MANSPIDER-OPERATOR.md`.

## Item 2 — Unify entrypoints (web / cli / tui on one backend) — ✅
- **3 entrypoints only** (`python/pyproject.toml` `[project.scripts]`): `purplesploit-cli =
  purplesploit.cli:main`, `purplesploit-tui = purplesploit.tui:main`, `purplesploit-web =
  purplesploit.web_portal:main`.
- **Shared backend:** all surfaces build their capability set through the single
  `build_full_registry()` factory (`registry/loader.py`), called by `registry_cli.py`,
  `ui/registry_commands.py`, `services/server.py` (web), `registry/cli.py`. One source of truth
  → identical capability reachability across web/cli/tui (149 capabilities).

## Item 3 — Detailed module explanations (discover, run, autopwn, …) — ✅
- Each command prints a description + a **WHEN TO USE** block (`validation/cli.py` help
  scaffolding via `_set_help`/`_append_help`/epilogs).
- `run --list` = technique catalog by family/purpose (no creds needed).
- `run TECHNIQUE --explain` = per-technique expanded help: purpose, `--target`→`--param`
  mapping, per-parameter explanation with constraint hints, mutating/destructive/recipe-verified
  flags, safety flags, and follow-up pointers. (Verified on `run KERBEROAST --explain`.)

## Item 4 — Proposals output shows the IDs to run with — ✅
- `discover --proposals` saves reviewed run proposals and renders each
  (`validation/render.py:217-228`) as:
  ```
    N proposal(s) — copy a command below to run a reviewed technique (full receipts in --json)
    <technique> on <host> [id <proposal_id>]
      <copyable, secret-safe command>
  ```
- The ID is the 20-char digest from `proposals.py:181` (`"id": proposal_id`), consumed by
  `run --proposal <ID>` (`cli.py:674`, `1029-1037`). The documented
  `discover --proposals` → `run --proposal <id>` path is fully wired and the ID is visible.

## Item 5 — Critical command-surface review + expanded per-command help (entire validate surface) — ✅
- Top-level `validate --help` is organized **by goal**: "Choose a command by goal (use when…)"
  grouped into *Read-only recon* / *Prove one technique* / *Compose · multi-hop* / *Credential
  store*, each command with a one-line "use when", plus worked examples.
- `--help-all` shows command guidance; `COMMAND --help-all` shows every flag (tiered help).
- **Entire surface** carries a description + WHEN TO USE with cross-references: verified on
  `discover`, `run`, `autopwn`, `chain`, `pipeline`, `ioc`, `adcs-inventory`,
  `adcs-pki-inventory`, `adcs-ca-info`, `creds`.

## Item 6 — Other ease-of-use / UI-UX improvements & gaps — ✅
- By-goal grouping + "use when" lines so a normal user can find the right command.
- Tiered help (`--help` → `--help-all`), teaching flags (`run --list`, `run … --explain`) that
  need no connection/credentials.
- Copyable, secret-safe proposal commands; live progress on long runs; JSON when piped
  (`--json`/`--human`).
- **NEW this cycle (v8.5.1): unknown-technique recovery.** `run <TYPO>` previously dumped
  argparse's wall of ~60 names with no guidance. A new `_technique_arg` converter
  (`validation/cli.py`) now names the bad value, suggests the closest real techniques
  (`difflib`), and points at `run --list` / `run <TECHNIQUE> --explain`. Gated by
  `tests/unit/validation/test_cli_help.py::test_run_unknown_technique_*`.

---

## Runtime evidence captured 12DEC2026 (reproduced against the live code)

**Item 4 — `discover --proposals` prints the run-with ID.** Driving the production
`render.emit(report, args, command="discover")` on a `proposals.save()`-shaped proposal prints:
```
Discovery (read-only)
  1 proposal(s) — copy a command below to run a reviewed technique (full receipts in --json)
  KERBEROAST on dc01.corp.local [id a1b2c3d4e5f60718293a]
    purplesploit validate run KERBEROAST --domain corp.local --dc-ip 10.0.0.10 --output ./run \
      --as-cred alice@corp.local --proposal a1b2c3d4e5f60718293a --share-protocol smb
```
The `[id …]` and the exact `run … --proposal <id>` follow-up are both shown. (Gate:
`tests/unit/validation/test_proposals.py` asserts `--proposal <id>` is in the stored command.)

**Item 6 — unknown-technique guidance (live):**
```
run KERBROAST          → error: unknown technique 'KERBROAST'. Did you mean: KERBEROAST,
                          TIMEROAST, TARGETED-KERBEROAST? Use 'run --list' … or 'run <TECHNIQUE> --explain' …
run ADCS-ESC14-C-USR   → Did you mean: ADCS-ESC14-C-USER, ADCS-ESC14-D-USER, ADCS-ESC14-C?
run ZZZQQQ             → unknown technique 'ZZZQQQ'. Use 'run --list' …   (no bogus suggestion)
run kerberoast         → accepted (normalizes to KERBEROAST; case-insensitive)
```

**Item 1 — MANSPIDER crawl runs against a LIVE SMB share (full round-trip).**
Stood up a real impacket `SimpleSMBServer` on `0.0.0.0:445` inside a rootless user+net namespace
(`unshare -Ur -n`; uid 0 in-ns, loopback up, 445 bindable) serving a temp dir as share
`SECRETS`, then ran the crawl against `127.0.0.1`:
- **Raw manspider over SMB:**
  ```
  [+] 127.0.0.1: Successful login as "pstest"
  [+] 127.0.0.1\SECRETS\Finance\2026\db-credentials.txt: matched "password" 1 times
  [+] Finished spidering 127.0.0.1
  loot: …/loot/127.0.0.1_SECRETS_Finance_2026_dbcredentials.txt   (downloaded)
  ```
  manspider authenticated over SMB, walked the UNC path, matched the planted secret, and
  downloaded the file.
- **The purplesploit SECRETS-SCAN manspider transport (end-to-end)** against the same live share
  (`_secrets_scan_manspider.run(...)` with a real `SubprocessRunner`):
  ```
  status : complete
  findings: 3   by_category: {'suggestive_name': 2, 'password_assignment': 1}
  files_scanned: 2  files_fetched: 2  hits: ['loc:…','loc:…'] (coded, opaque)
  loot_ref: loot:…   partial: False
  ```
  purplesploit's own code crawled the SMB share, fetched files, and detected 3 secret findings
  (the `db_password=` assignment + suggestive filenames). The password is **not** in the public
  envelope; it stays in the private argv and manspider's credential log is contained in an
  isolated `HOME`. 47 integration tests pass (`test_secrets_scan_manspider.py`).
- The SMB-share crawl argv the transport issues:
  `manspider <host> -u <user> -d <domain> -p/-H <secret> -dc-ip <ip> -l <isolated-loot> -s <size> -m <depth> -t <threads> -f <secret-filename prefilter>`.

---

**Conclusion:** all six items are implemented and present as of v8.5.1, with runtime evidence
captured above. Item 6 gained a concrete new improvement (unknown-technique recovery) this
cycle. No item is outstanding; the aranum live-enum + manifest-generation work (v8.5.0) was
additive and did not regress any of them.
