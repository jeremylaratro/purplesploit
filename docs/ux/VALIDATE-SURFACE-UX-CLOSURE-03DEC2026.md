# `purplesploit-validate` UX Review — Closure & Evidence — 03DEC2026

**Companion to:** `VALIDATE-SURFACE-UX-REVIEW-03DEC2026.md` (the review that opened these
findings). That review was written *before* the fixes landed; this document closes the loop
— for each finding it records the implemented fix (`file:line`), the measured before/after,
and how it was verified — and catalogs the broader UX/gap improvements and what remains
(goal items 5 and 6).

**Verification method:** the live CLI was installed into a clean venv
(`pip install -e python/`, reports `purplesploit 8.1.1` — these docs ship in that release;
the measured help/`--explain` behavior is unchanged since the fixes landed in v8.0.0–v8.1.0)
and every claim below was measured by running the command, not read from source alone.

---

## Part A — The four review findings, closed

| # | Finding (from the review) | Status | Evidence |
|---|---|---|---|
| 1 | Shared-flag flood: `run KERBEROAST --help` ≈170 lines, the two flags that matter buried under forging/share options | **Fixed** | `run KERBEROAST --help` now **83 lines**; advanced groups fold into `--help-all` (**211 lines**). `HelpAllAction` + `advanced_help` filter at `validation/cli.py:194,215-221,432-435`. |
| 2 | No per-technique help: 64 techniques, no readable list, no param discovery, blank `--param` help | **Fixed** | `run --list` prints a family-grouped catalog (`technique_help.catalog_text()`, `cli.py:201-210`); `run TECHNIQUE --explain` prints purpose, `--target` mapping, and **every** `--param` key with description/default/constraint (`technique_help.explain_text():116`). Measured: `run --list` 78 lines; `KERBEROAST --explain` 21 lines; `SHARE-LOOT --explain` 15 lines. |
| 3 | proposals → run broken at a TTY: count printed, IDs/commands never shown | **Fixed** | Human renderer now prints, per proposal, `technique on host [id …]` and the copyable command verbatim (secret-safe, no markup/rewrapping) — `validation/render.py:217-227`. `discover --help` EXPECTED OUTPUT documents it. |
| 4 | No command-selection guidance: flat 10-command list, no mental model | **Fixed** | Root `--help` groups commands **by goal** — *Read-only recon / Prove one technique / Compose · multi-hop / Credential store* — with a one-line "use when…" per command and three worked examples (`validation/cli.py:404-427`). |

**Net:** all four findings the review opened are resolved in code shipped in v8.0.0–v8.1.0,
and each is reproducible from the live CLI with the commands above.

---

## Part B — "Expanded help for each command" (goal 5)

The validate surface now answers the three operator questions the review said it could not:

1. **Which command do I want?** → `purplesploit-validate --help` (goal-grouped, with examples).
2. **What does this command do and need?** → every subcommand's `--help` carries
   `WHEN TO USE`, `REQUIRED`, `OPTIONAL`, `EXAMPLE`, `EXPECTED OUTPUT`, and
   `COMMON FOLLOW-UPS` sections (see `discover`/`run`/`autopwn` help). `--help-all` adds the
   advanced groups without cluttering the default view.
3. **What does this technique do and what params does it take?** → `run --list` then
   `run TECHNIQUE --explain`.

Each `--explain` also links the technique's operator guide when one exists
(`explain_text()` resolves `docs/<TECHNIQUE>-OPERATOR.md`), which is why the per-command
module guides (Part C) matter: they are the long-form companions the CLI points to.

---

## Part C — Module guides (goal 3)

Per-technique coverage exists in-CLI (`--explain`). What was missing were **command-level**
narrative guides for the core/new commands. Added in this change:

- `docs/DISCOVER-OPERATOR.md` — the read-only recon command, incl. the hybrid `--aranum`
  path (native IOC25 + recursive aranum enum) and the proposals workflow.
- `docs/RUN-OPERATOR.md` — proving a single technique: catalog → `--explain` → run → receipt.
- `docs/AUTOPWN-OPERATOR.md` — present; reconciled against current flags (`--execute`,
  `--scope`/`--scope-domain`, `--max-hops`/`--max-time`, `--retain-access`, `--dangerous`).

Integration guides shipped earlier (v8.1.0) cover the new backends: `FLEET-PRIVESC`,
`SECRETS-SCAN`, `MANSPIDER`, `ARANUM-ENUM`.

---

## Part D — Other UX/gap improvements delivered (goal 6)

Beyond the four findings, the effort closed these ease-of-use gaps:

- **Three commands, one tool** — `purplesploit-cli` / `-tui` / `-web`; the old entrypoints
  remain as deprecated aliases so existing muscle memory still works.
- **Surface parity** — the same capabilities (validate/discover/run + fleet-privesc,
  secrets-scan, aranum) are now reachable identically from CLI, TUI, and web via the shared
  broker, each pulling params/creds the same way (`registry` group, PRs #344/#345/#349).
- **Web is usable out of the box** — insecure-by-default (no token), the invalid-origin
  error fixed by a proper origin/CSRF guard, and job errors scrubbed of credentials.
- **Multi-share crawl** — repeatable `--share-local-path`; SMB-from-Windows mount handled.
- **Copy-paste honesty** — proposal commands and examples are emitted verbatim and
  secret-safe, so an operator can paste without editing.

## Part E — Remaining gaps / recommendations (not blocking)

Recorded for a later pass; none are regressions:

1. **`--explain` purpose strings are one-liners** for some techniques — the deep "why/when"
   lives in the operator guides, not inline. Acceptable (CLI stays terse; guides go deep),
   but a future pass could enrich the thinnest entries.
2. **No `--examples` flag** — examples live in each `--help` epilog; a dedicated
   `run TECHNIQUE --examples` could show a worked invocation per technique.
3. **TUI/web discoverability** parity with the CLI's goal-grouping is implemented but not
   re-reviewed here; a short TUI/web UX pass is the natural follow-up.

**Verdict:** goals 3, 5, and 6 are closed and evidenced. The validate surface is
discoverable (goal-grouped root help), self-teaching (`--list`/`--explain`/structured
per-command help), and documented (command-level operator guides). Remaining items are
enhancements, not defects.

---

## Part F — Final pass (03DEC, post-v8.1.1)

Closing the last review-coverage and gate items:

1. **Full review coverage confirmed.** The complete UX review (per-command
   help-quality table + prioritized P0–P2 list) was re-read and each item checked
   against the live CLI. All of P0-1 (proposals print), P0-2/P1-1 (`--param` help +
   `--list`/`--explain`), P1-2 (flag flood → `--help-all`), P1-3 (expanded help body
   on **every** command incl. the previously-thin `pipeline`/`chain`/`ioc`/`adcs-*`),
   P1-4 (goal-grouped root + `adcs-*` disambiguation), P1-5 (interlocks in flag help),
   and P2-2/P2-3/P2-4 are implemented. `ioc --help` now defines IOC25, gate semantics,
   and every column (P2-3).

2. **CLI → guide pointer (new, implemented this pass).** The review's #1 theme was
   "connect the command surface to knowledge already written." `discover`, `run`, and
   `autopwn` help now end with a `FULL GUIDE: docs/<CMD>-OPERATOR.md` pointer
   (`validation/cli.py` `_COMMAND_GUIDE`), with a test asserting the pointer appears
   **and** the named guide exists on disk. Commands without a guide omit it.

3. **`AUTOPWN-OPERATOR.md` rewritten** to the same 7-section structure as the
   discover/run guides (purpose, when-to-use, inputs, workflow, worked examples,
   output/proof, safety), preserving every verified flag and the retention/proof-only
   cleanup contract.

4. **Unification re-verified (goal 2).** `pyproject.toml [project.scripts]` exposes
   exactly three primary entry points (`purplesploit-cli`/`-tui`/`-web`) plus seven
   deprecated forwarding aliases; all three primaries install and run.

5. **Test gate — root cause fixed in the product.** The one failing test
   (`test_kali_release_bundle` relocatable-venv) was traced to `PYTHONPYCACHEPREFIX`
   leaking into the venv build: it redirects the built venv's `.pyc` into a mirror
   whose relative `RECORD` path re-embeds the scratch build-dir name, tripping the
   bundle's "no temporary build path" scan. **Fixed in the builder** (not just the
   harness): `scripts/build-kali-release.py` now strips `PYTHONPYCACHEPREFIX` and
   `PYTHONDONTWRITEBYTECODE` from the venv-build subprocess env (`_clean_subprocess_env`),
   so the bundle is relocatable regardless of the caller's shell. A unit test asserts
   the strip (and is proven to go RED if removed); the bundle test now passes **even
   with `PYTHONPYCACHEPREFIX` set**.

---

## Part G — Post-fix per-command ease-of-use ratings (goal 5)

Re-assessed against the **current** CLI (every rating measured by running
`<command> --help`), superseding the pre-fix ratings in the review's help-quality
table. Scale: good = a first-time operator can act from the help alone.

| Command | Pre-fix (review) | Now | What changed |
|---|---|---|---|
| root `--help` | good (no grouping) | **good** | commands grouped by goal (recon/prove/compose/store) with "use when…" + examples |
| `run` | thin (empty `--param` help) | **good** | `--list` catalog + `TECHNIQUE --explain` (params/target/defaults); flood folded to `--help-all`; FULL GUIDE pointer |
| `discover` | thin | **good** | WHEN-TO-USE/REQUIRED/EXAMPLE/EXPECTED-OUTPUT; proposals print `[id]`+command; FULL GUIDE pointer |
| `autopwn` | thin (dense) | **good** | full template; interlocks in flag help; `--goal` values listed; FULL GUIDE pointer |
| `pipeline` | thin/confusing (no epilog) | **good** | full template; states it is the legacy default and how it differs from `discover` |
| `chain` | confusing (no epilog) | **good** | full template with example |
| `ioc` | thin/confusing (just `--json`) | **good** | defines IOC25, gate semantics, and every column (P2-3) |
| `adcs-inventory` / `-pki-inventory` / `-ca-info` | thin/confusing (indistinguishable) | **good** | each has a distinct "use when…" and example (P1-4) |
| `creds` (+ sub-actions) | good / thin | **good** | store flags documented; secret-I/O epilog retained |

Conclusion: every command on the validate surface now reaches **good**. The flat,
flood-drowned, undiscoverable surface the review opened on is closed.

---

## Part H — End-to-end verification & the auto-own command (goals 1, 2, 3)

Verified by **running** the commands, not by inspecting config:

- **Unification (goal 2).** All three primary entry points launch:
  `purplesploit-cli --help`, `purplesploit-tui --help`, `purplesploit-web --help`
  each run; `pyproject.toml` exposes exactly those three plus seven deprecated
  forwarding aliases.
- **Shared registry / new integrations (goals 1, 3).** `purplesploit-cli registry
  list` prints the grouped catalog (aranum enumeration / local_privesc + module
  framework) and `registry explain aranum/privesc-enum` returns live metadata
  (credential requirements, read-only/destructive flags, script subsets) through
  the real broker. Documented in `REGISTRY-OPERATOR.md` (new).
- **MANSPIDER (goal 1).** Wired arm's-length: declared optional extra
  `manspider = ["man-spider"]`; **no `import man_spider`** anywhere in the tree;
  the backend invokes the `manspider` console script via subprocess
  (`_secrets_scan_manspider.py`: `argv = ["manspider", host, "-u", …]`); guide at
  `MANSPIDER-OPERATOR.md`.
- **"auto own" is `autopwn`.** There is no separate auto-own command; `autopwn` is
  the auto-own path (plan a fenced path, or `--execute` the gated rescan-and-hop
  loop), documented in `AUTOPWN-OPERATOR.md`.

---

## Part I — MANSPIDER network-share crawling, verified LIVE end to end (goal 1)

The MANSPIDER integration was exercised against a **real SMB server over the
network** (not a config/string grep), in two layers:

1. **Raw tool crawl.** The installed `manspider` console script crawled a local
   impacket SMB share (`man_spider`'s `host:port` support → an unprivileged port,
   no root): it authenticated, recursed into a subdirectory, matched files by
   filename regex, and **downloaded the loot** (`PUB\groups.xml` and
   `PUB\sub\groups.xml`).

2. **Full `validation/SECRETS-SCAN` adapter.** Driven through the real registry
   with `command_runner=None` (the real `SubprocessRunner`) against a Samba share
   published on port 445 (via a throwaway container, so the adapter's by-design
   single-host/port-445 validator was satisfied with a bare `127.0.0.1`). One
   invocation did the whole pipeline live:

   - real `manspider` subprocess crawled the share and **looted 5 files**;
   - the local content scanner scanned them and reported **3 findings**
     (`aws_access_key_id`, `password_assignment`, `dotenv`) from a planted
     `deploy.env`;
   - the result was `status: complete` with `files_scanned: 5`, `findings: 3`,
     an opaque `hits` reference and a `loot_ref` — and **no secret value** anywhere
     in the public envelope (secrets held out of band, per the adapter contract).

This confirms the end-to-end path — crawl → loot → content detection → secret-free
public result — works against a live SMB target. The arm's-length contract holds
(no `import man_spider`; subprocess-only), and the 47 `manspider`/`secrets-scan`
unit tests plus this live run together cover both the tool↔network and
adapter↔tool↔scan halves.

**Boundary.** Full live-fire against a production AD lab (GOAD: domain creds, ADCS,
delegation, relay) still requires the owner's lab and is out of reach from an
ephemeral cloud container; the local Samba target above substitutes only for the
SMB-crawl path.
