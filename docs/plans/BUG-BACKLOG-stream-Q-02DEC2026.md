# Bug backlog — Stream Q sweep of v7.6.0 (02DEC2026)

Live sweep of CLI / TUI / web dashboard against the owned GOAD lab. No source changed.
Triaged; owner = which unified-stream fixes it. Excludes already-known BUG-0/1, missing
`--share-local-path`, NFS #66291, autopwn `planning_failed`.

## HIGH
| ID | Surface | Summary | file:line | Owner |
|----|---------|---------|-----------|-------|
| H1 | web/entry | `purplesploit-api` (the "supported" API per DEPLOYMENT.md) has **no argparse** → `--help` crashes with a raw traceback; and it never mounts the validation router/dashboard — only `purplesploit-legacy-api` does, which docs say never to expose remotely. So the supported service can't serve the dashboard. | `services/server.py:52,95-105`; `docs/DEPLOYMENT.md:9-16,38-39` | **WEB/entrypoint consolidation** (resolved by the 3-command merge) |
| H2 | CLI | `--as-cred … --json` prints a human banner (`now acting as …`) to **stdout** before the JSON → corrupts the receipt for every command except the adcs-* trio. | `validation/cli.py:826-833` (banner should go to stderr unconditionally) | **CORE/CLI** |

## MEDIUM
| ID | Surface | Summary | file:line | Owner |
|----|---------|---------|-----------|-------|
| M1 | CLI+web | ADCS render undercounts: human summary prints `templates 0 · vulnerable 0` (reads non-existent keys; real schema has `published_template_refs`), never shows CA-level ESC6/8/11, silently truncates lists at 50 with no notice. Dashboard `doAdcs()` has the same gap independently (showed 6 of 40). | `validation/render.py:319-330`; `web/static/js/validation.js doAdcs()` | render→CORE, JS→WEB |
| M2 | web | Jobs panel shows "INCONCLUSIVE" for a failed async job — error carries only the exception **class name**, msg discarded; UI `finish()` only reads `result.receipt`, never `error`. Sync `/run` returns the real message. | `services/validation_jobs.py` (error=class name); `web/static/js/validation.js finish()` | WEB |
| M3 | web | In insecure/no-token mode the technique list never auto-loads (`if(token()) loadTechniques()`), so Discover→Run prefill silently no-ops. | `web/static/js/validation.js ~168, prefill()` | WEB |
| M4 | web | Discover accepts unresolvable `as_cred` (blank user → literal `@essos.local`) and silently runs **unauthenticated** when secret is blank (no warning), changing results (2 vs 11 viable). | `services/validation_api.py discover()`; `web/static/js/validation.js engBody()` | WEB |

## LOW (TUI unless noted) — all owner CORE/TUI except where marked
- L1 unguarded `input()` on EOF crashes w/ traceback: `ui/commands.py:2370` (defaults reset), `:2221` (hosts sudo) — siblings already wrap EOFError.
- L2 `jobs status/stop <bad id>` prints quoted `'Unknown in-process job: 1'`: `ui/commands.py:3683` + `core/jobs.py:167` (str(KeyError) reprs).
- L3 bare `sessions` prints "No all sessions": `ui/commands.py:5397,5453`.
- L4 `auto … --scope bogus` leaks `'bogus' is not a valid EnumScope` instead of listing scopes: `ui/commands.py:4280` ← `services/application.py:461`.
- L5 failed `use` (`""`, `-1`, `nosuch/module`) pollutes recent-modules.
- L6 `workflow create x --template nosuch` silently makes empty workflow.
- L7 weak input validation: `target notanip!!`, `cred :`, `cred x` accepted → `hosts` emits self-mapped garbage.
- L8 `wordlists list <category>` ignores the category.
- L9 `set TARGET …` failure gives no reason/valid-options.
- L10 help panel has a bogus "agents" entry (wrapped `ligolo auto` fragment).
- L11 CLI `--host-alias foo` (no `=`) silently dropped: `validation/cli.py:166-171`. [CORE/CLI]
- L12 CLI `--timeout` / `--share-max-*` accept negatives unvalidated: `validation/cli.py:310`. [CORE/CLI]
- L13 CLI `--json --human` together: last wins, not rejected as conflicting. [CORE/CLI]
- L14 CLI KERBEROAST missing-target error names internal `principal`, not `--target`. [CORE/CLI]
- L15 docs: `CHANGELOG.md` stops at 6.9.0; no 7.0–7.6 entries. [release hygiene]
- L16 web UX grab-bag: Jobs/Credentials blank until manual Refresh; no job-cancel button though endpoint exists; `doCaInfo()` naive-truncates JSON to invalid text; long Discover shows static "discovering…" no progress; layout width shifts on wide tables. [WEB]
- L17 hygiene: `.data` created as import-time side effect at package root (`main.py:65-67`, `api/server.py:162-163`); `ui/command_mixins/` is dead code duplicating live `ui/commands.py` handlers. [CORE]

## Verified working (no bug) — ioc (25 techniques), creds add/list/reveal, ADCS *collection*
(ESC1/2/3/9/13/15/17 + CA ESC6/8/11), discover determinism, discover password redaction,
insecure portal startup. Rendering of ADCS is the only ADCS defect (M1).
