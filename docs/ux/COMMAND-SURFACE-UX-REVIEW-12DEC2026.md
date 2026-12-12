# Critical command-surface UX review — validate (12DEC2026, v8.5.1)

A critical review of the whole `purplesploit validate` command surface against the original
goal's item 5 ("critical review of the current command surface... how easy is it for a normal
user to find the right command... understand what the module does... very clear explanations,
details for each command in expanded help format") and item 6 ("find any other ease-of-use,
UI/UX improvements or gaps, and create and implement improvements").

This supersedes the earlier `VALIDATE-SURFACE-*` reviews by adding an **exhaustive** (not
spot-checked) coverage audit of all commands AND all techniques, plus the one new improvement
implemented this cycle.

## Method
1. New-user walkthrough from the entry point: `purplesploit-cli --help` → `validate --help` →
   a command's `--help` / `--help-all` → `run --list` → `run <TECHNIQUE> --explain`.
2. **Exhaustive programmatic audit** (reproduced against the live code) of every command and
   every implemented technique — not a sample. Script enumerated the parser's subcommands and
   `IMPLEMENTED`, then checked each for the required help content.

## Exhaustive coverage audit — result

| Surface | Count | Clarity check | Result |
|---|---|---|---|
| Commands (incl. `creds` subcommands) | **14** — `adcs-ca-info, adcs-inventory, adcs-pki-inventory, autopwn, chain, creds, creds add, creds clear, creds export, creds list, discover, ioc, pipeline, run` | every `--help` contains all of WHEN TO USE / REQUIRED / OPTIONAL / EXAMPLE / EXPECTED OUTPUT / COMMON FOLLOW-UPS | **0 missing a section** |
| Techniques (`run --list` catalog) | **64** | each has a one-line `— description` in the grouped catalog | **0 missing a description** |
| Techniques (`run <T> --explain`) | **64** | each produces a non-trivial explanation with a PARAMETERS section | **0 weak/short** |

Gated in-tree by `tests/unit/validation/test_cli_help.py`
(`test_all_commands_and_store_actions_follow_expanded_help_template`,
`test_run_list_is_grouped_complete_and_offline`, `test_every_technique_can_be_explained`).

## Assessment by UX dimension

- **Can a normal user find the right command?** Yes. `purplesploit-cli --help` routes to
  `validate / registry / report / playbook` and notes subcommands work directly. `validate
  --help` groups commands **by goal** ("Read-only recon", "Prove one technique", "Compose /
  multi-hop", "Credential store") with a one-line "use when" per command and worked examples.
- **Can they understand what a module does?** Yes. Each command has a WHEN TO USE block with
  cross-references ("use discover before run", "chain composes a fixed path, autopwn rescans").
  `run --list` catalogs all 64 techniques by family with a purpose line and
  mutating/destructive/recipe-verified flags (no connection/credentials needed). `run <T>
  --explain` gives target meaning, every parameter with a constraint hint, safety flags, and
  operator-guide pointers.
- **Expanded help format.** Tiered: `--help` shows the curated template; `--help-all` shows
  every flag in named groups. Uniform across all 14 commands.
- **Error recovery.** Improved this cycle — see below.
- **Safety clarity.** Destructive/mutating techniques are flagged in the catalog and gated
  behind `--allow-destructive --yes`; `--explain` restates the gate.
- **Output clarity.** Human summary on a TTY, JSON when piped (overridable with
  `--json`/`--human`); long runs show live progress; proposals print the copyable
  `run --proposal <id>` follow-up with its ID.

## Gap found and FIXED this cycle (item 6)
- **Unknown-technique error gave no guidance.** `run <TYPO>` fell to argparse's default dump of
  all ~60 technique names. **Fixed** (v8.5.1): a `_technique_arg` converter names the bad value,
  suggests the closest real techniques (`difflib` — recovers typos in long names like
  `ADCS-ESC14-C-USER`), and points at `run --list` / `run <TECHNIQUE> --explain`. Case-insensitive
  input preserved. Tests: `test_run_unknown_technique_*` in `test_cli_help.py`.

## Minor observations (reviewed, no change needed)
- **Top-level `purplesploit-cli --help`** is terse (no examples), but it routes clearly and
  points at the richer `validate --help`. Acceptable — the depth belongs on the surface the user
  lands on, not the router. *Disposition: keep.*
- **`--explain` requires TECHNIQUE before the flag**; giving `run --explain` alone returns a
  clear error ("put TECHNIQUE before --explain; use run --list for choices"). *Disposition:
  keep — the error is self-correcting.*
- **Unknown *flags*** still get argparse's default error. Flags are far fewer than techniques and
  are enumerated in `--help`/`--help-all`, so a did-you-mean there has low value. *Disposition:
  defer (document-and-move-on).*

## Verdict
The validate command surface is clear and complete: all 14 commands carry the full expanded-help
template and all 64 techniques are catalogued and explainable, verified exhaustively rather than
sampled. The one concrete ease-of-use gap found (unknown-technique recovery) was implemented and
tested in v8.5.1. Remaining observations are minor and dispositioned. Items 5 and 6 are closed.
