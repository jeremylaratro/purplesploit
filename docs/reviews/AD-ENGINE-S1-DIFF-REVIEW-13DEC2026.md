# AD engine S1 (ingestion) — cross-family diff review, 2 rounds (13DEC2026)

**Artifact:** S1 ingestion diff (interop AD modules + `EdgeType` additions + `ad-ingest` CLI) for
`docs/plans/PLAN-AD-ANALYSIS-ENGINE-DESIGN-13DEC2026.md`. **Author model:** Opus (Claude).
**Reviewer:** Codex `gpt-daybreak-blue-latest` (cyber-top), read-only, file handoff. **Rounds:** 2
(the cap). All code-checkable claims were verified against source before acceptance; all findings
incorporated with regression tests.

## Round 1 — FIX-FIRST, 8 findings, all fixed
| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| 1 | BLOCKER | Live BloodHound secrets (`Properties`, retained records) reach the graph + `to_dict` | `sanitize_graph` boundary in `ingest_ad`: drop raw-record metadata + recursively redact every node/edge/graph property+metadata |
| 2 | BLOCKER | Redaction missed Kerberos/hash variants + string blobs; `_ALLOW_EXACT` un-redacts | expanded secret patterns; `_ALLOW_EXACT` kept only when value is simple (bool/int/None/short-unspaced) |
| 3 | HIGH | Identity index false-merges on recycled FQDN / reused IP; misses real SID+FQDN bridge | SID authoritative; weak-key match with conflicting SID rejected; multi-node matches absorb into the SID canonical |
| 4 | HIGH | Merged orphan stays in `to_dict`; only outgoing edges reattached | `_absorb` reattaches in+out edges then physically removes the orphan; IP-only HOST upgrades in place |
| 5 | HIGH | aranum real shape ignored (`raw.state`, `subject.url`); closed ports → positive facts | facts read from merged raw+attributes+subject; derived only when `state=="open"`; missing → `unknown`; state never defaulted to open |
| 6 | MEDIUM | UAC missing→affirmative; string `sAMAccountType`; primaryGroupID unwired | UAC tri-state (`unknown`); int-coerce; primaryGroupID membership edge |
| 7 | MEDIUM | bloodyAD crashes on in-memory/malformed input; DN-key identity lost | input-type guard before `Path`; tolerant JSON → `[]`; DN injected as `distinguishedName` |
| 8 | MEDIUM | Cyclic `merged_into` infinite loop | `_live` follows pointers with a visited set |

## Round 2 (verify) — FIX-FIRST: 5 FIXED, 3 incomplete + 1 new; all now fixed
- **FIXED (verified):** #3, #4, #5, #7, #8.
- **Finding 1 incomplete →** graph-*level* `metadata.unsupported_records` still serialized. **Fix:** `sanitize_graph` now recursively strips raw keys from **graph-level** metadata too (`_deep_strip_raw`) and redacts it. Test: `test_sanitize_graph_strips_graph_level_unsupported_records`.
- **Finding 2 incomplete →** missed `rc4`/`arcfour`/`des_cbc`/bare `aes`/`kerberosKey`/`krb5Key`. **Fix:** added those patterns (bare `des` deliberately excluded to avoid redacting `description`). Test: `test_redact_covers_remaining_kerberos_key_families`.
- **Finding 6 incomplete →** `primaryGroupID` lookup missed BloodHound groups keyed `bloodhound:<SID>`. **Fix:** `wire_membership` resolves the primary group through the `IdentityIndex` by SID. Test: `test_primary_group_joins_bloodhound_keyed_group`.
- **NEW HIGH →** bloodyAD `--bh` zip imports bypass the index and `ingest_ad` didn't adopt them, so a later aranum record duplicated the computer. **Fix:** `ingest_ad` calls `index.adopt_existing()` once before the aranum overlay (covers the BloodHound source and bloodyAD-zip). Test: `test_bloodyad_bh_zip_computer_joins_aranum_overlay`.

## Verification
All code-checkable round-1 and round-2 claims reproduced against source before fixing (e.g.
`to_dict` serializes `graph.metadata`; BloodHound stores `unsupported_records` there; node ids
embed type). 29 AD interop tests pass; full `tests/unit` gate green (see the release commit).
Per the 2-round cap, the round-2 fixes are proven by the regression tests above rather than a 3rd
review round.
