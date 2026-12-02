# CLI output & feedback

How `purplesploit-validate` presents results, progress, and errors to an operator.
(Living reference; see also `OPERATOR-PLAYBOOK.md` and the per-technique
`*-OPERATOR.md` docs.)

## Output modes — readable by default, JSON when piped

Every command chooses its output format automatically:

- **On a terminal** → a **readable summary** (tables, a PASS/NOT PROVEN verdict,
  step lists).
- **Piped or redirected** (`| jq`, `> file`, CI, tests) → the **raw proof JSON**,
  byte-for-byte as before. No script or integration needs to change.

Override the choice on any command:

| Flag | Effect |
| --- | --- |
| `--json` | force the raw JSON receipt (what you pipe to `jq` / save for a report) |
| `--human` | force the readable summary (even when redirected) |
| *(neither)* | `auto` — human on a TTY, JSON otherwise |

```
purplesploit-validate ioc                 # readable table on a terminal
purplesploit-validate ioc --json | jq .    # raw JSON for tooling
purplesploit-validate run DCSYNC … --json > dcsync.json   # save the receipt
```

## Live progress

Long-running commands (`run`, `discover`, `autopwn`, `pipeline`, the ADCS
inventories) show a **spinner + elapsed time on stderr** while they work, so you
can see the tool is alive. Progress is on **stderr only** — stdout stays clean, so
`run … --json > file` still writes clean JSON to the file and shows progress on the
terminal. Without a terminal (piped stderr), there is no spinner.

## Reading a technique result

A `run <TECH>` summary shows a verdict and the steps:

```
KERBEROAST  PASS
  ✓ ticket captured
  steps:
    ✓ confirm_precondition
    ✓ roast
  receipt: ./run/receipts/KERBEROAST.json
```

| Verdict | Meaning |
| --- | --- |
| **PASS** | the technique was proven (`complete: true`) |
| **NOT PROVEN** | it ran but did not reach its success predicate (see the steps/errors) |
| **INCONCLUSIVE** | a prerequisite or the tooling prevented a decision (not a negative result) |

Mutating techniques also show `mutation applied; rollback ✓`. The full machine
receipt is always written under `<output>/receipts/` and printed with `--json`.

## Errors

Errors render as a plain sentence plus a remediation hint, with the fixed
non-secret code in parentheses:

```
✗ No interactive terminal to read the secret.  (no_terminal)
  → Run in a real terminal; over SSH use -t. The secret is never read from a pipe/redirect.

✗ A required tool/library is missing: nxc.  (missing_dependency:nxc)
  → Install it (Kali ships most; else scripts/install-ad-toolchain.sh).
```

Piped, the same error is the original `{"errors": [...], "reason": "..."}` JSON.

## Security note

Rendering only shows the already-secret-free proof receipt and the **masked**
credential list; recovered secret values are never placed in normal output. Reveal
stored values deliberately with `creds list --show-flag` (on `/dev/tty` only).
