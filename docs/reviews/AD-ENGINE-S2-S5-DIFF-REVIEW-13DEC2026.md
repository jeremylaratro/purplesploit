# AD engine S2–S5 (analysis / viz / playbooks) — cross-family diff review, 2 rounds (13DEC2026)

**Artifact:** S2 escalation analysis (`ad_transitions`, `ad_classify`, `ad_search`), S3 attack-path
page, S4/S5 playbook recommender + tasker (`ad_playbook`, `ad-playbooks.html`). **Author:** Opus
(Claude). **Reviewer:** Codex `gpt-daybreak-blue-latest` (cyber-top), read-only. **Rounds:** 2 (cap).
All code-checkable claims verified against source; all findings incorporated with regression tests.

## Round 1 — FIX-FIRST: 1 BLOCKER, 3 HIGH, 2 MEDIUM
| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| 1 | BLOCKER | `run_playbook` fail-open: no automation/validation check, `bool(execute)` coerced `"false"`→True, one `execute=True` blanket-confirmed every step, `validation/; id` passed the prefix check | Fail-closed: run only `automatable` + strict-regex + registered capabilities; execute requires `execute is True`; per-step confirmation by index; strict `_CAP_RE` in `validate_playbook` |
| 2 | HIGH | Control-only rights treated as compromise → the search chained through a `WriteDacl`-controlled node to assume its group memberships (invented paths) | `COMPROMISE_EFFECTS` vs `control`; state-based `(node, compromised)` Dijkstra expands outbound only from a start or a compromise arrival; `GenericAll`=compromise, `WriteDacl`/`WriteOwner`/`Owns`/configure-RBCD/GPO=control |
| 3 | HIGH | `GenericWrite` defaulted every non-group/computer target to user (kerberoast on a DOMAIN); unknown rights defaulted to traversable control (`ReadProperty`→escalation) | `GenericWrite`/`AllExtendedRights` only map techniques for known target classes; read-only rights emit no transition; unknown rights → `advisory` (never automatable) |
| 4 | HIGH | Both pages inserted `p.cost`/`p.hops`/`s.order` into `innerHTML` unescaped → load-file XSS | all JSON-boundary values escaped via `esc()` before `innerHTML` |
| 5 | MEDIUM | One distance per node hid alternative routes | state keyed `(node, compromised)` keeps a control and a compromise route per node |
| 6 | MEDIUM | Tier-0 name match was substring (`"Domain Admins Audit"` flagged) | exact normalized name match, GROUP-type only |

## Round 2 (verify) — FIX-FIRST: 4 FIXED, 2 incomplete; now fixed
- **FIXED (verified):** #2, #3, #4, #6.
- **Finding 1 incomplete →** preview (`execute=False`) still called `broker.run`, so a registered
  non-mutating capability (LAPS/GMSA/DCSYNC read) executed during a "preview"; duplicate `order`
  values let one confirmation authorize multiple steps. **Fix:** fully fail-closed — a step reaches
  the broker ONLY when `execute is True` AND its unique 0-based index is in `confirmed_steps`;
  unconfirmed steps are returned `planned` and never executed; `validate_playbook` rejects duplicate
  orders. Tests: `test_run_playbook_preview_executes_nothing`,
  `..._executes_only_confirmed_index_not_blanket`, `..._truthy_non_true_execute_runs_nothing`,
  `test_validate_rejects_duplicate_order`.
- **Finding 5 incomplete →** `_best_state` picked `min(cost)`, which could prefer a cheaper
  control-only route over the compromise route. **Fix:** `_best_state` prefers the compromise state
  `(tgt, True)` whenever it exists. (Surfacing multiple alternative routes per target remains a
  future refinement.)

## Verification
All code-checkable claims reproduced against source. 22 S2–S5 tests pass (12 escalation + 9
playbook + 1 end-to-end CLI pipeline), plus the S1 ingestion suite; full `tests/unit` gate green
(see the release commit). Per the 2-round cap, the round-2 fixes are proven by the regression tests
above rather than a 3rd review round. A known honest limitation: a `WriteDacl`/control terminal is
reported as a `control` finding (`terminal_compromised:false`), not a full takeover — the operator
performs the follow-on grant+op.
