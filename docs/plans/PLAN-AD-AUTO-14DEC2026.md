# Plan — `ad-auto`: one-command BloodHound auto-analyzer (14DEC2026)

## Objective

Acceptance criterion: `purplesploit-cli ad-auto <bloodhound.zip|dir|*.json>` with **no required
flags** produces a single self-contained HTML report that shows every escalation path to a
high-value target, with per-step run-commands (instructions) and plain-English explanations — the
"just run it against a dump" UX toward the goal of purplesploit as the #1 AD assessment tool.

Depends on the corrected escalation engine shipped in **v8.8.0** (delegation/SID-history + the
authorization-vs-key search semantics). Builds on existing pieces: `interop.ad_ingest` (BH zip/dir/
json), `validation.ad_search.find_escalations`, `validation.ad_playbook` (recommender), and the
`web/static/ad-attack-paths.html` SVG viewer (its layout/escape JS is the basis for the embedded
report graph).

## Owner decision (14DEC2026)

Default start-set = **all non-Tier-0 principals → every high-value target** (honor BloodHound
`owned`/`highvalue` marks when present). When no `--owned` is given, **print a warning** that
`--owned <SID|name>` focuses the analysis and is more useful. `--owned` (repeatable) narrows the
start-set; `--target` (repeatable) adds explicit targets.

## Sprints

### S1 — all-principals start-set (Opus; `validation/ad_search.py` or `ad_classify.py`)
- Add a helper to derive the default start-set: every `USER`/`COMPUTER` principal that is **not**
  high-value (and not a structural-only node), used when `controlled` is empty and auto-mode is on.
- `find_escalations` (or a thin `find_all_escalations` wrapper) accepts an `auto=True`/explicit
  start-set so the existing explicit-`controlled` behavior is unchanged.
- Bound/rank output (reuse `top_k`, `max_cost`); de-duplicate by (start,target) keeping the cheapest.
- Tests: all-principals finds a path an explicit-start run finds; owned/highvalue marks honored;
  explicit `--owned`/`--target` still scope correctly; Tier-0 principals are not used as starts.

### S2 — explanation layer (Opus; new `validation/ad_explain.py`)
- Pure function: `explain_step(step) -> str` and `explain_path(path) -> str`, generating a
  plain-English "why this works" from a transition's `right`/`technique`/`effect`/`automation`/
  `confidence`/`notes` (no new facts invented; a lookup keyed on `right`/`technique` with the step's
  concrete source/target labels filled in). Deterministic, offline, secret-free.
- Tests: each supported right/technique yields a specific, correct sentence; an unknown right yields
  a safe advisory sentence; explanations contain no secret-bearing fields.

### S3 — self-contained HTML report (Codex; new `interop/ad_report.py` + inline template)
- `render_report(graph, escalations, playbooks) -> str`: one standalone HTML doc (no server, no
  external JS) embedding the data as JSON + the SVG graph layout/escape logic adapted from
  `ad-attack-paths.html`, the ranked path list, per-step `registry run` commands, and the S2
  explanations. All text HTML-escaped; shell values single-quoted; secret-redacted input only.
- Tests: report is a single file, contains the graph + each path + its explanation, and no
  `<script src=...>`/external fetch; XSS-escaping of a hostile AD-derived label.

### S4 — CLI wiring (Codex; `interop/ad_auto_cli.py` + register in `cli.py`)
- `ad-auto <sources...>` positional (zip/dir/json; auto-detect source type), `--owned` (repeat),
  `--target` (repeat), `-o/--out-dir` (default cwd), `--open` optional. No `--owned` → stderr
  warning. Emits `<name>-report.html` + `graph.json` + `paths.json` + `playbooks.json`.
- Tests: end-to-end on a fixture dump produces the HTML + JSON; the no-`--owned` warning fires; a
  bad path errors cleanly.

## Split (codex-interop)

| Artifact | Owner | Reviewer | Handoff |
|---|---|---|---|
| S1 all-principals mode | Opus | Codex (cyber-top) | in-session |
| S2 explanation layer | Opus | Codex | in-session |
| S3 HTML report | Codex Daybreak Blue | Mythos / Opus | worktree |
| S4 CLI wiring | Codex | Opus | worktree |

Cross-family review of each diff (reviewer ≠ author). Ship as the next release (v8.9.0) when S1–S4
form a coherent increment. Baselines + per-sprint regression manifest captured at each sprint's base.
