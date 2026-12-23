---
name: focused-tests
description: Picks and runs the smallest PurpleSploit pytest selection that decides whether a change works. Use before running or recommending any test in this repository, and when tests fail to import, contact a host, get skipped, or fail only in CI.
---

# Focused tests

`CLAUDE.md` says when each level of testing is due. This skill covers how to run the small ones here.

## 1. Use the right interpreter

The system Python usually lacks FastAPI and prompt_toolkit, so collection fails with `ModuleNotFoundError`. That is not a
test result. The virtual environment is in the primary checkout, and linked worktrees have none:

```bash
cd "$(git rev-parse --show-toplevel)/python"
PY="$(git rev-parse --path-format=absolute --git-common-dir)/../python/.venv/bin/python"
"$PY" -B -c 'import purplesploit; print(purplesploit.__file__)'
```

The printed path must be in **your** worktree. The environment has an editable install of the primary checkout, so running
from any other directory tests that code instead. Always start in `python/` and use `-m pytest`, not the `pytest` script.

## 2. Do not let a test contact a host

`test_real_psexec_submit_passes_validation_with_context` submits a real module with a fixed private address and made-up
credentials. If Impacket is on `PATH`, it starts the tool and waits about 35 seconds for the network. Leave it out whenever
you select `tests/unit/registry`, or anything wider:

```bash
"$PY" -B -m pytest -q -p no:cacheprovider tests/unit/registry \
  --deselect tests/unit/registry/test_review_fixes.py::test_real_psexec_submit_passes_validation_with_context
```

Say in the report that you left it out. A new test must inject `command_runner` or `aranum_runner` through
`make_runtime` in `tests/unit/registry/_helpers.py`, or patch `execute_command`. "The tool is probably absent" is not isolation.

## 3. Pick the files

Paths are under `tests/unit/`. Times are from one workstation.

| You changed | Run | About |
|---|---|---|
| `registry/loader.py`, an adapter, a module's operations | `test_module_catalog_integrity.py test_registry_cli.py ui/test_registry_commands.py api/test_registry_api.py` | 35 s |
| Entry points, web or CLI composition | `test_surface_parity.py test_entrypoints.py` | 40 s |
| `validation/render.py`, `validation/cli.py`, help text | `validation/test_render.py validation/test_cli_help.py` | 2 s |
| `web/static/`, `services/operator_api.py` | `api/test_operator_console.py api/test_validation_js.py` | 25 s |
| What a result, report, log or history may show | `registry/test_gate_secret_absence.py test_merge_review_remediation.py interop/test_ad_audit_fixes.py api/test_portal_compat_security.py` | 8 s |
| The version | `api/test_server_s23.py` | 10 s |
| `vendor/aranum/` | `registry/test_aranum_wheel_safety.py` | 30 s |
| Other `package-data` or `MANIFEST.in` entries | No test covers them. Build and list the wheel: `version-release`, section 3, steps 2 and 3 | |

For anything else, find the test by symbol: `git grep -ln '<symbol>' -- tests`.

## 4. Read the result

- `-k` with no match exits 5 and "deselected" is not "passed". Read the count.
- `test_validation_js.py` skips most of its tests when `node` is missing. Report the skips.
- `tests/unit/conftest.py` moves the home directory for unit tests only. A command you run by hand creates files in the
  real `~/.purplesploit`, even one that only lists things. `PURPLESPLOIT_DATA_DIR` alone does not stop that: set `HOME`,
  `PURPLESPLOIT_HOME` and `PURPLESPLOIT_DATA_DIR` together, as the Check section of `surface-parity-change` does.
- An interrupted run leaves `python/.unit-home-*` behind. Remove only the ones your run made.
- Run a regression test against the old code first and see it fail.

## 5. When CI is red

Compare with the last run on `main` before blaming the change. Old `gh` versions have no `--branch` flag, so filter:

```bash
gh run list --limit 40 --json headBranch,name,conclusion,databaseId --jq '.[] | select(.headBranch=="main")'
gh run view <id> --log-failed
```

A failure that is already on `main` is a separate item. Report it; do not hide it in your change.
A step that never started, because an earlier one failed, has not passed.

## Report

Give the command, how many tests passed, failed and were skipped, what you left out, and what you did not run.
