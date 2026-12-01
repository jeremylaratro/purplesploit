# Test card — Sprint 1 (OP-1 honest deps/errors, OP-2 error enum) — 30NOV2026

Base SHA `870f833`. Plan: `docs/plans/PLAN-operator-usability-fixes-30NOV2026.md`.
Runner: `/tmp/ps-operator-venv` (impacket+certipy+ldap3+dev).

## (a) No regression
- Baseline: `tests/unit/validation` = **2191 passed** @ `870f833`
  (`BASELINE-operator-fixes-30NOV2026.txt`).
- After Sprint 1: **2207 passed** (2191 + 16 new; 2 pre-existing contract tests updated in place to
  the new `reason` shape — `test_creds_export_rejects_non_file_and_invalid_index`,
  `test_store_errors_never_print_exception_values` — their secret-safety assertions kept).
- No previously-passing test failed, skipped, or was renamed away. GREEN.

## (b) New behavior proven
- `test_operator_honest_errors.py` (14) + `test_share_loot.py` missing-dep (2):
  - Python ImportError at the SHARE-LOOT connect boundary → per-share outcome
    `missing_dependency:impacket` / `:pyNfsClient` (NOT "unreachable").
  - Allowlisted module names surfaced; non-allowlisted → bare `missing_dependency` (no leak).
  - `SubprocessRunner` ENOENT → `RunResult.missing_tool=<basename>` →
    `missing_dependency:<tool>`; timeout is NOT a missing tool.
  - Base executor boundary: ImportError → `missing_dependency` not `executor_exception`.
  - Credential errors → fixed enum: `no_terminal`, `invalid_index`, `not_exportable`,
    `store_corrupt`, `invalid_value`, `store_io`, `unexpected` — always from `_CRED_REASONS`.
- **Install-smoke (AC1):** wheel `purplesploit-7.0.0` → fresh no-site-packages venv →
  `pip check` clean → `import impacket`, `import certipy` OK → console scripts present →
  `purplesploit-validate ioc` runs → `run --help` lists SHARE-LOOT/ADCS-ESC1/DCSYNC. A plain
  install can now do SMB+ADCS (before: impacket absent → SHARE-LOOT "unreachable").

## (c) New gate shown able to go RED
- Gate = `test_credential_error_never_leaks_secret_or_path` (no secret/path in the error channel).
- RED proof: mutated the handler to serialize `str(exc)` (added `"_leak": str(exc)`); the test
  **FAILED** — the sentinel secret `LEAK_CANARY_…` and path `/var/private/op/creds.json`
  appeared in stdout. Reverted; re-ran → **GREEN** (1 passed). `cli.py` restored to the intended
  OP-2 diff only.
- Falsifier is correct for an *absence* assertion: the subject (a secret-bearing exception) is
  present and non-empty, so a vacuous pass is impossible.

Result: all three Phase-7 obligations GREEN.

## Re-scope (post Phase-6 review)
Sprint 1 = impacket dep + OP-1a (Python ImportError) + OP-2 enum only. OP-1b (subprocess ENOENT) and
OP-5 (certipy command-name) deferred to Sprint 1b. Tests now: classifier (incl. no-name, submodule,
non-allowlisted), base-executor-boundary ImportError, SHARE-LOOT connect + discovery-time ImportError,
OP-2 enum (exact-equality, monkeypatched tty), secret gate over stdout+stderr. Final: validation
suite **2207 passed**; gate RED-proven for both stdout and stderr leaks; install-smoke proves SMB on a
plain install (impacket resolves; certipy present but command-name fix is 1b).
