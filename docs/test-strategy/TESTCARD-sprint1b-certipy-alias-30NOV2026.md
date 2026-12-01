# Test card — Sprint 1b (OP-1b subprocess missing-tool honesty; certipy name via env) — 30NOV2026

Base SHA `e447daa`. Runner `/tmp/ps-operator-venv`.

## Design (after Phase-6 review REWORK → structural simplification)
The first cut aliased `certipy-ad`↔`certipy` in-code. The review showed that is unsafe: an
unrelated PyPI `certipy` (LLNL) exists, process-PATH ≠ exec-PATH, and cwd-ENOENT is ambiguous. The
user also confirmed **Kali is the target** (binary is `certipy-ad` there). So the in-code alias was
**dropped**. Instead: the code keeps invoking `certipy-ad`; the environment provides that name (Kali
natively; non-Kali via `scripts/install-ad-toolchain.sh`, which now shims `certipy-ad` → the
installed AD-Certipy). Honest missing-tool surfacing stays.

## (a) No regression
- Baseline `tests/unit/validation` = **2207 passed** @ e447daa. After: **2214 passed** (2207 + 7).
  No previously-passing test regressed. GREEN.

## (b) New behavior proven (`test_subprocess_tool_resolution.py`, 7)
- Missing tool binary (ENOENT, not resolvable on the **exec-env PATH**) → `RunResult.missing_tool` =
  basename (non-secret); full path stays in `error`; `missing_dependency_from_result` →
  `missing_dependency:<tool>`.
- **Missing cwd is NOT attributed to the tool** (binary resolves → `missing_tool` None).
- `shutil.which` is resolved against the **merged env PATH** (not the process PATH).
- Timeout is not a missing tool.
- `missing_dependency_from_result` uses ONLY the structured field (a bare error-text marker is not
  enough — it cannot tell a missing binary from a missing cwd).
- `first_successful` all-absent → sentinel names the first missing tool; a present-but-failing tool
  in the chain is NOT reported as missing (honest negative).
- Receipt wiring: the three `first_successful` consumers (`rbcd`, `roast`, `generic_all`) now append
  `missing_dependency_from_result(res) or <legacy-error>`, so an all-absent toolchain names the tool
  in the operator receipt instead of `rbcd_write_failed`/`roast_no_hash`.
- **Live host check:** `install-ad-toolchain.sh` shim created `certipy-ad` → AD-Certipy v4.8.2
  (ly4k), so ADCS executors resolve the correct binary on this non-Kali host.

## (c) New gate
N/A — no new custom acceptance/validation gate; ordinary unit assertions with correct falsifiers
(missing-binary vs missing-cwd vs timeout vs present-but-failing each asserted).

## Backlog
OP-1c: direct-RunResult executors (not using `first_successful`) still map an absent subprocess tool
to their own legacy error; wiring those to `missing_dependency` is deferred (not a regression).

## Round-2 review fixes (REWORK → resolved)
- MEDIUM (cwd/exec ENOENT + PATH semantics): the ENOENT guard now excludes a chdir-first failure
  (`exc.filename == cwd`) and resolves the binary via `os.get_exec_path(merged)` (handles unset PATH
  → `os.defpath`), not `merged.get("PATH")`. Tests added: missing-cwd+missing-binary → not a missing
  tool; `get_exec_path` semantics.
- LOW (receipt propagation): added a real receipt-level test driving `KERBEROAST.run()` with an
  all-absent toolchain → the receipt carries `missing_dependency:<tool>` (not `roast_no_hash`). rbcd
  and generic_all use the identical one-liner (res in scope, verified). Suite 2214 → 2217.
