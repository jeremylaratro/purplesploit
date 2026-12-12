# Cross-family diff review — aranum live-enum + manifest-driven generation (v8.5.0)

**Artifact:** Sprint 1+2 of `docs/plans/PLAN-ARANUM-LIVE-ENUM-AND-MANIFEST-GEN-11DEC2026.md`
(implements the full model of `docs/adr/ADR-ARANUM-PURPLESPLOIT-SEPARATION-11DEC2026.md`).
**Base:** `origin/main` @ `c14c667` (v8.4.0). **Files:** `python/purplesploit/registry/adapters/aranum.py`,
`python/purplesploit/registry/loader.py`, `python/tests/unit/registry/test_aranum_adapter.py`.
**Author model:** Opus (Claude). **Reviewer model:** Codex `gpt-6.1-sol` (bulk tier), read-only, file handoff.
**Rounds:** 2 (the cap). Round-2 findings fixed + verified by empirical repro + regression tests (no round 3 — 2-round rule).

## Round 1 — 3 HIGH, all fixed

| # | Finding | Fix | Regression test(s) |
|---|---------|-----|--------------------|
| 1 | `_default_aranum_runner` raised only on `missing_tool`; launch error / timeout / nonzero exit returned normally → `_run` published `status="complete", ran=true` on a failed run. | `_raise_on_stage_failure` raises a coded `ProviderError` on `missing_tool`, launch `error`, `timed_out`, or a rc outside the per-stage OK set. `ProviderError` is a `RegistryError`, passed through `provider_guard` unchanged → `_run` returns `status="error", ran=true` with the coded reason. | `test_default_runner_nonzero_enum_is_error_not_complete`, `..._timeout...`, `..._launch_error...` |
| 2 | Malformed manifest broke registry construction: `{"dispatchers":null}`→TypeError, `"services":null`→AttributeError (iteration/access outside guards); raw-name dedup let `7` and `"7"` collide into one id → `DuplicateCapability`. | `_generated_dispatcher_providers` returns `[]` if `dispatchers` is not a list; coerces `services`/`defaults` to dict; per-record try/except; coerces name to `str().strip()` before the dedup set. | `test_generation_tolerates_null_dispatchers`, `..._null_services`, `..._dedups_int_and_str_name_collision`, `..._skips_nonlist_dispatchers` |
| 3 | Runner ran only `auto-enum.sh`, which produces the raw tree but **not** the advertised `findings.json` (`report.py` does) → `findings_ref` pointed at a nonexistent file. | Runner now runs enum **then** report stage (`report.py <-o dir>` vendored / `aranum report` installed), parses `-o` from argv, and raises `aranum_findings_missing` if `findings.json` is absent after both stages. | `test_default_runner_report_failure_is_error`, `..._missing_findings_json...`, `..._success_produces_findings_file` |

## Round 2 — 2 NEW HIGH, both verified real and fixed

### A — partial enum still reported `complete` (aranum.py runner summary)
Round-1 #1 whitelisted enum exit `{0,4}`. But `auto-enum.sh` exit **4** means ≥1 dispatcher
failed; for a **single-service** generated capability (`--only <svc>`) that is the one requested
service, so `complete` over-claimed. Verified: aranum's own chain (`aranum.py` `_run_report_chain`,
rc `not in {0,4}`) treats 4 as "ran, partial", not success. `report.py` in fact only exits
`0`/`2`/`130` (no `return 1` in `main`), so the "report exit 1 = partial" half of the claim is
inexact — but the enum-4 half is correct and material.

**Fix:** `complete` is claimed **only** when both stages exit `0`. The runner emits an
`incomplete` flag (`enum_rc != 0 or report_rc != 0`); `_run` maps it to `status="incomplete",
ran=true` with `findings_ref` still populated (forgiving — findings preserved, completion not
over-claimed). Hard failures still fold to `error`. Regression:
`test_default_runner_enum_exit4_is_incomplete_not_complete`, `test_default_runner_report_nonzero_is_incomplete`.

### B — malformed per-service metadata crashed the whole catalog (aranum.py `describe()`)
`__init__` used `svc_meta or {}`; a non-dict **truthy** value (`services["smb"] = 7`) passed
through unchanged, then `describe()` → `_meta_value` → `"key" in 7` → `TypeError`. `describe_all`
wraps each `describe()` in `provider_guard("describe_failed")` **inside** the loop, so one bad
provider aborted the **entire** registry catalog. `{"phases": null}` crashed the same way
(`for p in None`). Verified by direct repro (both raised `TypeError`).

**Fix:** `__init__` coerces `record`/`svc_meta`/`defaults` with `isinstance(..., dict)` (not
`or {}`); `describe()` guards `tool_family` and `phases` to iterables of the right shape, so it
can never raise regardless of manifest content. Registry-level `describe_all` unchanged (scope
discipline). Regression: `test_generated_describe_tolerates_nondict_service_meta`,
`..._null_phases_and_tool_family`, `test_generation_malformed_metadata_does_not_break_describe_all`.

## Confirmed GOOD across both rounds
Password-bearing argv stays private for both capability types; the public envelope excludes
stdout/stderr and carries only coded status + the registry-owned findings path; `--only` passes
the manifest name as a separate argv element (no shell interpolation); the original null-container
and normalized-name-collision cases are fixed; report-execution + missing-artifact rejection work
on both runner branches (installed CLI and vendored).

## Verification method
Codex ran read-only (workspace blocked broad test execution — it confirmed via in-memory probes +
2 selected tests). Both round-2 findings were **independently reproduced locally** before fixing.
Local gate for the aranum surface: **50** adapter tests + **2** manifest-parity = 52 passed.
Full `tests/unit` gate re-run after the round-2 fixes (see the release commit / plan doc).
