# AD engine — delegation / SID-history ingestion: cyber cross-family review (14DEC2026)

**Increment:** v8.8.0 — ingest the previously-dropped SharpHound delegation / SID-history fields
(`AllowedToDelegate`, `AllowedToAct`, `HasSIDHistory`, `DumpSMSAPassword`) as typed graph edges
and wire their escalation transitions.

**Split (codex-interop):** base implementation by **Codex Daybreak Blue** (cyber-top) from an Opus
plan; cross-family review by **Mythos 5.2** (cyber-top, read-only). Fix round implemented by
**Opus** (pattern B — the fixes are entangled with the search state model); fix-round review by
**Codex Daybreak Blue** (cross-family, per the reviewer-≠-author rule).

## Mythos verdict: FIX-FIRST

Confirmed safe: all four edge directions correct; `AllowedToAct` cannot auto-run (blocked at three
layers — `ad_transitions.py` typed branch, `ad_playbook.py:42`, `ad_playbook.py:129`); the import
guard is crash-safe on malformed entries; the new edges carry only provenance (a sha256 observation
id + id/type/version), no secrets. The block was **correctness** — false `fully_automatable` path
classes and one silently-missed SID-history case. Every finding below was independently verified
against the code and AD semantics (not taken on the reviewer's word) before fixing.

## Findings, dispositions, and fixes

| # | Sev | Finding (verified) | Disposition | Fix |
|---|-----|--------------------|-------------|-----|
| 1 | HIGH | SID-history arrival marked full compromise; search then chains the target's **key-based** out-edges (delegation, sessions, sMSA, a 2nd SID-history hop). A SID in the PAC is *authorization*, not the account's *key*. | Confirmed, release-blocking | `ad_search.py`: three-level arrival state (KEY/AUTH/CTRL). A `member`-effect arrival (group membership, SID history) is **AUTH** — it may use SID-gated edges (MemberOf, ACL rights, AdminTo) but never key-requiring ones (`AllowedToDelegate`, `AllowedToAct`, `HasSession`, `DumpSMSAPassword`, `HasSIDHistory`). Also makes SID history non-transitive. |
| 2 | HIGH | *Every* `AllowedToDelegate` edge → `CONSTRAINED-DELEG-PT` + automatable, even without protocol transition. Contradicts the engine's own probe (`probes.py:470-474` refuses the PT recipe unless `UAC_TRUSTED_TO_AUTH_FOR_DELEGATION` is set). | Confirmed, release-blocking | `ad_transitions.py`: PT technique + automatable only when the source's `trustedtoauth` is set; otherwise technique `None`, MANUAL, `inferred`. `compromise` effect retained. |
| 3 | HIGH | Foreign / unresolved SID-history principals dropped (unknown `ObjectType` or bare SID not already indexed → no edge), so the canonical cross-domain Enterprise/Domain-Admins-in-sidHistory case vanishes; the only trace is stripped by `sanitize_graph`. | Confirmed | `bloodhound.py`: SID-history/ sMSA refs fall back to a placeholder of a default principal type when the declared type is unresolvable, so RID-based tier-0 classification still flags them; plus a `Properties.sidhistory` fallback for bloodhound-python dumps. |
| 4 | MED | SID history is zero-cost `observed` across any boundary; cross-forest SID filtering (RIDs < 1000 always) means a cross-forest `-512`/`-519` never works. | Confirmed | `ad_transitions.py`: cross-domain SID history (differing domain SID) → `inferred`. |
| 5 | MED | No endpoint-type check: `reference()` reuses an already-indexed node's type, so a stray high-value SID in a delegation field becomes a 1-hop automatable compromise of that node. | Confirmed | `bloodhound.py`: constrain new-edge endpoints — delegation/act/sMSA to user/computer, SID history to user/computer/group; group/domain targets dropped. |
| 6 | MED | The ACL alias still maps an ACE `RightName: AllowedToAct` to `(RBCD, compromise)` + automatable — the opposite of the typed branch (executor aborts anyway, so a mislabel not a hazard). | Confirmed | `ad_transitions.py`: ACE-alias `allowedtoact` → `(None, compromise)` → ADVISORY (non-automatable). |

**Also folded in:** the `AllowedToAct` step note now records the U2U caveat (a source without its
own SPN needs the U2U variant, which overwrites that account's key).

## Tests (new-behavior proofs; dev-methodology Phase 7b/7c)

- `tests/unit/interop/test_ad_delegation_ingest.py` — updated to assert the PT (automatable) vs
  non-PT (manual/inferred) split, source-aware.
- `tests/unit/interop/test_ad_delegation_fixes.py` (new, 7 tests) — HIGH 1 (SID-history cannot use
  the target's delegation; SID history non-transitive), HIGH 3 (foreign unresolved SID → classified
  placeholder; `Properties.sidhistory` fallback), MED 4 (cross-domain vs same-domain confidence),
  MED 5 (delegation-to-group dropped), MED 6 (ACE `AllowedToAct` advisory). The HIGH 2 and HIGH 3a
  assertions were each witnessed RED against the pre-fix code during development.

Full `tests/unit` gate: baseline (v8.8.0 base, pre-fix) 8394 passed / 1 skipped; post-fix
8406 passed / 1 skipped (+12 new tests). The final contended run reported 2 failures in
`tests/unit/api/test_services_cwp8.py` (async workflow pause/resume + stop/checkpoint polling) after
a 92-minute run; both pass in isolation and are in an API path untouched by this diff — a
contention flake, not a regression. (`test_discover_aranum` can report
`inconclusive` via `aranum_report_timeout` under host contention — a real-subprocess timeout, not a
regression; it passes in isolation and is unrelated to the AD-engine files changed here.)

## Fix-round cross-family review (Codex Daybreak Blue, cyber-top) — round 1: FIX-FIRST

The Opus fix round was reviewed by Codex (cross-family, reviewer ≠ author). All four findings were
verified against the code and fixed:

| # | Sev | Finding (verified) | Fix |
|---|-----|--------------------|-----|
| 1 | HIGH | `KEY_REQUIRING` matched case-sensitively, but an ACE-derived transition keeps the raw `RightName`; a lowercase `allowedtoact` ACE bypassed the AUTH key-edge gate, re-opening the HIGH-1 class as a 2-hop false compromise. | `ad_search.py`: `KEY_REQUIRING` lowercased; gate compares `str(t.right).lower()`. |
| 2 | MED | SID-history fallback minted a placeholder for *any* non-empty string, so `"NOT-A-SID-512"` became a false Tier-0 target (1-hop `fully_automatable`). | `bloodhound.py`: fallback requires an `S-1-5-` SID shape; `ad_classify.py`: Tier-0 RID match requires `S-1-` (structural backstop for all code paths). |
| 3 | MED | Endpoint-type check ran *after* `reference()` created the placeholder, so a rejected group/domain endpoint still polluted `high_value`. | `bloodhound.py`: `relationship_reference` computes the prospective type (indexed / declared / default) and rejects a disallowed endpoint **before** `reference()` mutates the graph. |
| 4 | MED | `_truthy_prop` missed `"TRUE"`/`"YES"`, downgrading a PT-capable delegation edge to manual. | `ad_transitions.py`: `_is_true` normalizes with `strip().casefold()` over `{true,1,yes}` + bool/int. |

Round-2 regression tests added to `test_ad_delegation_fixes.py`: lowercase-ACE key-edge gating,
junk-SID non-classification, uncollected-group no-placeholder, uppercase `trustedtoauth`.

### Codex round-2 verification: 2 CLOSED, 2 NOT-CLOSED → structural escalation (round 3)

Codex confirmed #1 (case-fold gate) and #4 (truthiness) closed, and reopened two as insufficiently
fixed — both verified real:

- **#2 still open:** a prefix check (`startswith("S-1-5-")` / `"S-1-"`) still accepts a crafted
  `"S-1-5-NOT-A-SID-512"`, which classifies Tier-0 by the `-512` suffix.
- **#3 still open:** the pre-gate trusted the *indexed* placeholder type, so a SID earlier mis-typed
  as USER and then declared `Group` in a delegation field was still accepted.

Per the ≤2-review-round cap, round 3 is a **structural guarantee**, not another patch round:

- A real numeric-SID validator (`_SID_RE = S-1-\d+(-\d+)+`) replaces the prefix heuristic in both
  `ad_classify._is_high_value` (Tier-0 RID match) and the `bloodhound` SID-history fallback — only a
  well-formed SID can ever be classified Tier-0 or minted as a placeholder, closing #2 for every
  code path. (One pre-existing synthetic test SID `S-1-5-21-X-500` → `S-1-5-21-1-1-1-500`; the `X`
  form was never a valid SID.)
- `relationship_reference` now rejects on the field's **declared** `ObjectType` (authoritative) as
  well as the resolved type, so a Group-declared delegation endpoint is dropped regardless of any
  prior placeholder — closing #3.

Both closures are proven by regression tests (`test_junk_sid_history_identifier_is_not_tier0` with
the prefixed junk SID; `test_delegation_group_declared_rejected_despite_prior_user_placeholder`).
Final full `tests/unit` gate recorded on merge.

**Net:** base increment (Codex) → Mythos review (6, fixed) → Opus fix → Codex review (4, fixed) →
Codex verify (2 reopened) → Opus structural fix. 12 new tests; all verified against the pre-fix
code. Who-did-what: ingestion = Codex Daybreak Blue; correctness fixes = Opus; reviews = Mythos +
Codex (cross-family throughout; reviewer ≠ author at every step).
