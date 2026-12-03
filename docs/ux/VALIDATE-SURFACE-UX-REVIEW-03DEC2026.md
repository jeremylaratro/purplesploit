# `purplesploit-validate` Command-Surface UX Review — 03DEC2026

**Scope:** Ease-of-use / discoverability review of the `purplesploit-validate`
CLI surface only — argparse definitions, help strings, epilogs, examples
(`validation/cli.py`), human rendering (`validation/render.py`), the
proposals handoff (`validation/proposals.py`), and technique param specs
(`executors/base.py` + `executors/onhost_search.py`). The attack `modules/`
tree was deliberately not read.

**Method:** Ran `--help` on the root and every subcommand/sub-action in
`/tmp/ps-operator-venv`; cross-read the argparse source, the renderer, and the
proposals producer/consumer.

**Surfaces reviewed:** 15 help screens — root + 10 top-level subcommands
(`pipeline`, `run`, `discover`, `autopwn`, `chain`, `creds`, `ioc`,
`adcs-inventory`, `adcs-pki-inventory`, `adcs-ca-info`) + 4 `creds`
sub-actions (`list`, `add`, `clear`, `export`). `run` exposes **64** techniques
as positional choices; `ioc` reports only the **25**-technique IOC25 set.

---

## Executive summary

The engine is powerful and the *security* ergonomics are genuinely good
(secret-safe I/O, loud destructive gates, humanized error codes with fix hints).
But the **operator-facing discoverability is weak**, and it fails a normal
operator in four compounding ways:

1. **Shared-flag flood.** Every "real" command (`pipeline`/`run`/`discover`/
   `autopwn`/`chain`) inherits the *entire* shared option set — ~45 flags
   including the whole `SHARE-LOOT` group, ticket-forging key-file flags,
   spray-file flags, and scoring plumbing (`--score-proof`, `--proof-truth`,
   `--host-alias`, `--aranum-bin`). `run KERBEROAST --help` is ~170 lines and
   buries the two flags that matter (`--target`, `--param`) under forging and
   share-crawl options that have nothing to do with Kerberoasting. Signal-to-noise
   is the single biggest usability problem.

2. **No per-technique help at all.** `run` accepts 64 techniques but there is
   **no way from the CLI** to (a) get a readable technique list, (b) learn what
   any technique does, or (c) learn which `--param KEY=VALUE` keys a technique
   accepts or what its `--target` means. `--param` on `run` has a **blank help
   string**. The param knowledge lives in each executor's `param_specs()`
   (name + description + default + validator — e.g. `onhost_search.py` has 9
   fully-described params) but is never rendered anywhere. The only way to
   discover params today is to run `discover --proposals` and read JSON, or to
   trigger an `unknown_parameter` error.

3. **The proposals → run path is broken for terminal users (confirmed).**
   `discover --proposals` builds a fully-copyable `run … --proposal <id>`
   command string per proposal, but the human renderer prints only a *count* and
   then tells the user to "run the printed lines" — **lines it never prints**.
   At a TTY the operator gets no IDs and no commands; they must re-run with
   `--json` and dig the `command` field out by hand. Detail + exact fix in §4.

4. **No command-selection guidance.** The root list is a flat 10 commands with
   one-line blurbs and no grouping. A normal operator cannot tell `pipeline` vs
   `discover` vs `autopwn` apart by goal, and the three `adcs-*-inventory`
   commands are near-indistinguishable one-liners. There's a `run` vs
   `discover`/`chain`/`autopwn` mental model that is never stated.

A large amount of the missing content **already exists** as per-technique
`docs/*-OPERATOR.md` files (e.g. `HOST-FILE-SEARCH-OPERATOR.md`,
`PASSWORD-SPRAY-OPERATOR.md`, `AUTOPWN-OPERATOR.md`, the ADCS-ESC series) — but
nothing in the CLI points to them. The highest-leverage work is *connecting the
command surface to knowledge that is already written*, plus trimming the flag
flood and fixing the proposals print.

---

## Per-command help-quality table

| Command | Rating | Specific gaps |
| --- | --- | --- |
| root `--help` | **good** | Clear one-liner per command, good examples, a `--json` tip, and a pointer to per-command help. Missing: no grouping by goal (read-only vs single-technique vs multi-hop vs store mgmt); doesn't explain the `pipeline`-is-default legacy behavior; doesn't state the `run` vs `discover`/`autopwn`/`chain` model. |
| `pipeline` | **thin/confusing** | One-liner "enumerate and validate findings" only; **no description, no epilog, no example.** Doesn't say it's the legacy default, that it needs `--nmap`/`--findings-json` or runs aranum enum itself, or how it differs from `discover`. Inherits the full 45-flag flood. |
| `run` | **thin** (good epilog, bad body) | Epilog is helpful (`--target` = primary object, with 3 examples; mutating → `--allow-destructive --yes`). But: 64-technique choice list renders as one unreadable comma-blob; **`--param` help is empty**; no per-technique param/target discovery; flag flood (forging + SHARE-LOOT + spray shown for every technique). `--proposal` help is terse ("accept a stored scan proposal after a fresh prerequisite check") and doesn't say it requires `--as-cred` or forbids `--target`/`--param`. |
| `discover` | **thin** | Good epilog + example and clear `--exploit`/`--proposals` text. But: doesn't explain `--param TECHNIQUE.KEY=VALUE` must be a *public selector* (fails with a cryptic code otherwise); BloodHound flags don't state the `--proposals`+`--scope-domain` prerequisite or the `--scope-domain must == --domain` rule (all enforced only at runtime via `parser.error`); flag flood. The viability table legend (OK/?/✗) is in the epilog but not near the output. |
| `autopwn` | **thin** (dense but under-explained) | `--execute`/`--dangerous`/`--proof-only`/`--review-hops` are described, and the epilog shows dry-run vs gated-exec. But `--scope`, `--scope-domain`, `--goal`, `--kill-file`, `--max-time` have **no help text**; `--goal` default is an opaque `states.S_DA` with no hint of valid values; the many interlock rules (`--proof-only` ⊥ `--retain-access`, BloodHound/`--as-cred` require `--execute`, etc.) surface only as runtime `parser.error`s. Flag flood. |
| `chain` | **confusing** | One-liner "compose a capability path" + **no epilog, no example.** `--goal`, `--allow-crack`, `--map TECH=TARGET` have no/placeholder help; only `--param` has an example. A normal operator cannot author a `--map`/`--goal` invocation from this help. Flag flood. |
| `creds` (parent) | **good** | Clear sub-action list, strong epilog on secret I/O and `--insecure`. Minor: store options (`--output`, `--cred-store-dir`, `--cred-store-file`) duplicated on parent *and* each sub-action with no help text; accepting them on "either side" is unexplained and confusing. |
| `creds list` | **thin** | Store-path flags unexplained; doesn't say `--show-flag` needs a TTY (or `--insecure`), nor what columns `list` prints. |
| `creds add` | **thin/good** | `--secret`/`--type` well described; but `--domain`/`--user` have no help, and it doesn't state the secret is prompted on `/dev/tty` with echo off (that's only in the parent epilog). |
| `creds clear` | **thin** | No confirmation prompt and no warning in help that it wipes the store irreversibly. |
| `creds export` | **good** | `index` positional and `--file` ("existing paths refused") are clear; could name what's exportable (retained PFX/ccache only) inline rather than only via the `not_exportable` error. |
| `ioc` | **thin/confusing** | Help body is literally just `--json`/`--human`. No explanation of what IOC25 is, what "gate open/closed", "selected/registered/recipe-verified/certified", or "required_variants" mean. The root one-liner ("honest readiness") is jargon. This is the closest thing to a technique catalog and it's undocumented. |
| `adcs-inventory` | **thin** | `--vulnerable` is explained; everything else bare. Doesn't say it wraps Certipy, is read-only, writes `adcs-inventory.json`, or how it differs from the other two adcs-* commands. |
| `adcs-pki-inventory` | **thin/confusing** | One-liner "forest PKI Configuration object inventory" — indistinguishable from the others to a normal operator. No description/example. |
| `adcs-ca-info` | **thin/confusing** | One-liner "Enrollment Services CA and published-template information" — overlaps conceptually with `adcs-inventory`; no guidance on which to pick. |

---

## §4 — The proposals → run path (confirmed bug + exact fix)

**Confirmed.** Producer `proposals.offer()` (`proposals.py:220-228`) returns, per
accepted proposal, a dict:

```python
{"id": proposal_id,          # 20-hex id, e.g. "a1b2c3d4e5f6a7b8c9d0"
 "technique": finding.technique,
 "host": finding.host,
 "selectors": bound,          # the public param bindings
 "command": command}          # FULL copyable: shlex.join([... "run", TECH,
                              #   "--domain", ..., "--as-cred", sel,
                              #   "--proposal", id, ...])
```

The orchestrator passes this list straight through as `report["proposals"]`
(`orchestrator.py:466,475`). It is present in the `--json` output.

The **human** renderer `_render_discover()` (`render.py:217-220`) does only:

```python
props = report.get("proposals")
if props:
    c.print(f"  [dim]{len(props)} proposal(s) written — run the printed "
            "`run ... --proposal <id>` lines (or copy them from the --json output)[/dim]")
```

So at a TTY the operator is told to "run the printed `run … --proposal <id>`
lines" — **but no such lines are ever printed.** They get a bare count and a
dead-end instruction. The only recovery is to re-run `discover --proposals
--json` and extract `.proposals[].command`. For the headline feature of the
read-only→reviewed-run workflow, this makes the follow-up effectively
undiscoverable from the terminal. (`discover`'s epilog has the same tell: "see
them with `--json`".)

**What the human output SHOULD print.** For each proposal, print the id,
technique, host, and the copyable command on its own line, e.g.:

```
  2 proposal(s) — copy a line to run the reviewed technique:

  • KERBEROAST on svc_sql@corp.local   [id a1b2c3d4e5f6a7b8c9d0]
    purplesploit validate run KERBEROAST --domain corp.local --dc-ip 10.0.0.10 \
        --output ./run --as-cred alice@corp.local --proposal a1b2c3d4e5f6a7b8c9d0 \
        --share-protocol smb
  • RBCD on WS01$@corp.local            [id 0f1e2d3c4b5a69788796]
    purplesploit validate run RBCD ... --proposal 0f1e2d3c4b5a69788796 ...
```

Concretely, replace the single `len(props)` line with a loop over `props` that
prints `r["technique"]`, `r["host"]`, `r["id"]`, and `r["command"]` verbatim
(the command is already secret-safe — paths/secrets are excluded by
`offer()`/`_private_inputs()`). Keep a one-line header with the count. Preserve
the "(full receipts in `--json`)" hint. No producer change is required — the
data is already there; only the render loop is missing. Also fix the now-false
wording so it no longer references "printed lines" unless they are printed.

---

## Prioritized improvements

### P0 — correctness / blocking a normal workflow

- **P0-1 Print the proposal lines (the §4 fix).** Make `_render_discover`
  iterate `report["proposals"]` and print id + technique + host + copyable
  `command` for each. This is a ~10-line render change and unblocks the
  advertised discover→run handoff at a terminal. Fix the misleading "run the
  printed lines" wording in both the renderer and the `discover` epilog.

- **P0-2 Give `run --param` a help string and per-technique param discovery.**
  `--param` currently has empty help. At minimum add help text
  (`KEY=VALUE, repeatable; see the technique's accepted params`). Then add a
  real discovery path (see P1-1) because param keys are otherwise unknowable
  without triggering an error or reading JSON.

### P1 — high-impact discoverability

- **P1-1 Per-technique explain command.** Add `purplesploit-validate run
  --list` (grouped technique catalog: technique → family → one-line purpose →
  mutating?/verified?) and `run <TECHNIQUE> --explain` (or `--describe`) that
  prints: one-line purpose, what `--target` means *for that technique*, the
  accepted `--param` keys with description + default + bounds (straight from
  `param_specs()` — the data already exists, e.g. the 9 specs in
  `onhost_search.py`), whether it's mutating/destructive, and the matching
  `docs/<TECH>-OPERATOR.md` pointer. This single feature closes the biggest gap
  (items 2 in the summary) and reuses existing data + existing operator docs.

- **P1-2 Cut the shared-flag flood per command.** Stop attaching the full
  shared parser (SHARE-LOOT group, `--forge-key-*`, `--ca-pfx-file`,
  `--spray-*-file`, `--score-proof`, `--proof-truth`, `--host-alias`,
  `--aranum-bin`) to commands that don't use them. Options: (a) split shared
  flags into argparse groups and only include the relevant groups per command;
  (b) move rarely-used scoring/forging/share flags into named groups with a
  one-line group header and suppress them from the default help (show with a
  `--help-advanced` or `--help-all`); (c) at minimum, reorder so the
  command-specific flags appear *first*, not after 40 inherited ones. Goal: a
  `run`/`discover`/`autopwn` help screen that fits a terminal and leads with
  what matters.

- **P1-3 Expanded help body for every command (template in §Template).** Each
  command's `description`/epilog should carry: one-line purpose, when-to-use,
  required vs optional args with meaning, one example, expected output, and
  common follow-ups. Today only `run`/`discover`/`autopwn`/`creds` have epilogs;
  `pipeline`/`chain`/`ioc`/`adcs-*` have none.

- **P1-4 Group and disambiguate the root command list + the 3 adcs-* commands.**
  Group the root listing by goal:
  - *read-only recon:* `discover`, `adcs-inventory`, `adcs-pki-inventory`,
    `adcs-ca-info`, `ioc`
  - *prove one technique:* `run`
  - *compose / multi-hop:* `chain`, `autopwn`, `pipeline`
  - *credential store:* `creds`

  And add a one-line "use this when…" to each `adcs-*` command stating the
  concrete difference (Certipy vuln scan of CAs/templates vs forest PKI config
  objects vs Enrollment-Services CA + published templates).

- **P1-5 Surface runtime interlocks in help, not just as `parser.error`.**
  Document the prerequisite/conflict rules in the relevant flag help:
  `--proposal` requires `--as-cred` and forbids `--target`/`--param`;
  `discover` BloodHound flags require `--proposals`+`--scope-domain` (== domain);
  `autopwn --execute` requires `--yes --allow-destructive` + a scope fence + typed
  acceptance; `--proof-only` ⊥ `--retain-access`; `--cleanup-as-cred` is only for
  specific techniques. These are currently learned only by failing.

### P2 — polish / consistency

- **P2-1 Unify terminology.** `--param` metavar is `TECHNIQUE.KEY=VALUE`
  (`discover`) vs `TECH.KEY=VALUE` (`autopwn`, `chain`) vs bare `KEY=VALUE`
  (`run`). Standardize on one spelling (`TECHNIQUE.KEY=VALUE`) and explain in
  each why the prefix is/ isn't needed (run's technique is positional).
- **P2-2 Fill in the blank-help flags:** `--domain`, `--dc-ip`, `--user`,
  `--password`, `--aes-key`, `--output`, `--timeout`, `--goal`, `--allow-crack`,
  `--map`, `--scope`, `--scope-domain`, `--kill-file`, `--max-time`,
  `--aranum-bin`, and the `creds` store flags all render bare. Give each a short
  description; `--goal` especially needs its valid values (capability states).
- **P2-3 `ioc` help body** should define IOC25, gate semantics, and each column
  (registered / recipe-verified / certified / required_variants).
- **P2-4 Render the 64-technique choice list readably** (it's currently a single
  wrapped comma-blob). Suppress the positional metavar and point to `run --list`.
- **P2-5 `creds clear`** should warn (help text + ideally a confirm prompt) that
  it irreversibly wipes the store.
- **P2-6 Collapse duplicated `creds` store options** or document why they're
  accepted on both the parent and the sub-action.

---

## Proposed EXPANDED-HELP TEMPLATE

Every command's help (argparse `description` + `epilog`, `RawDescriptionHelpFormatter`)
should contain these seven sections. Keep it tight — a screenful, not a manual.

```
<one-line purpose>
  e.g. "discover — read-only: probe every technique from one credential and
        report which are viable; optionally emit ready-to-run proposals."

WHEN TO USE
  One or two sentences placing this command against its neighbors.
  e.g. "Use before `run`: discover tells you WHICH techniques are viable and
        writes copyable `run --proposal` commands. Use `run` to prove one.
        Use `autopwn`/`chain` to compose multiple hops."

REQUIRED
  --domain DOMAIN      target AD domain (DNS form, e.g. corp.local)
  --dc-ip  DC_IP       domain controller IP for LDAP/Kerberos
  <auth>               one of --password | --hash | --aes-key | --as-cred
  <command-specific required args, flagged as required>

OPTIONAL (most-used first)
  --target OBJECT      <meaning IN THIS COMMAND/technique>
  --param K=V          <meaning + where to discover keys: `run <T> --explain`>
  <then advanced groups, folded under a one-line header or --help-all>

EXAMPLE
  purplesploit-validate <cmd> --domain corp.local --dc-ip 10.0.0.10 \
      --user alice --password '***' <command-specific flags> --output ./run

EXPECTED OUTPUT
  What the human summary shows (verdict/table/path) and where artifacts land
  (e.g. "writes <output>/receipts/<TECH>.json; proposals under <output>/proposals/").
  Note: human summary on a TTY, JSON when piped; add --json to force JSON.

COMMON FOLLOW-UPS
  The literal next commands, e.g.
    discover --proposals → copy a printed `run … --proposal <id>` line
    run (mutating)        → add --allow-destructive --yes
    creds list            → see recovered credentials for the next hop
```

For `run` specifically, `run <TECHNIQUE> --explain` should additionally print the
per-technique block: purpose, `--target` meaning, `--param` keys (name,
description, default, bounds from `param_specs()`), mutating/destructive flags,
and the `docs/<TECH>-OPERATOR.md` link.

---

## Top 5 highest-impact findings

1. **Proposals are unusable from a terminal (P0-1).** `discover --proposals`
   builds copyable `run … --proposal <id>` commands but the human renderer prints
   only a count and falsely says it "printed the lines." The data is already in
   `report["proposals"][].command`; add a render loop. Headline-feature breakage,
   trivial fix.

2. **No per-technique help and no technique list (P0-2/P1-1).** 64 techniques,
   zero in-CLI explanation of what any does, what its `--target` means, or which
   `--param` keys it takes (`run --param` help is even blank). The data exists in
   `param_specs()` and in `docs/*-OPERATOR.md`; expose it via `run --list` /
   `run <T> --explain`.

3. **Shared-flag flood drowns every command (P1-2).** ~45 inherited flags
   (SHARE-LOOT, forging key-files, spray files, scoring plumbing) appear on
   `run`/`discover`/`autopwn`/`chain` regardless of relevance, pushing a
   `run KERBEROAST --help` to ~170 lines and burying `--target`/`--param`.

4. **No command-selection guidance (P1-4).** Flat 10-command list with no goal
   grouping; `pipeline` vs `discover` vs `autopwn` and the three near-identical
   `adcs-*-inventory` commands can't be told apart from their one-liners.

5. **Interlock rules are invisible until you fail (P1-5) and many flags have no
   help (P2-2).** Prerequisites/conflicts (`--proposal`↔`--as-cred`, autopwn
   `--execute` gate, BloodHound prerequisites, `--proof-only`↔`--retain-access`)
   and core flags (`--goal`, `--map`, `--scope`, `--domain`, …) are undocumented
   in help, so operators learn the surface by trial and error.
