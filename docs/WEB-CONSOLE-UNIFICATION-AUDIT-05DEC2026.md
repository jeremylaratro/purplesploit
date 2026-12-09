# PurpleSploit Web Console Unification Audit

Date: 5 December 2026  
Baseline: `main` at `2353dd0` (`v8.2.0`), synchronized with `origin/main`

## Outcome

PurpleSploit now has one supported web composition root, one versioned API, one
shared `Framework` database/session, one execution registry/broker, and one
responsive operator console. The three installed commands remain
`purplesploit-web`, `purplesploit-cli`, and `purplesploit-tui`.

The canonical web surface is:

- application: `purplesploit.services.server.build_application()`
- browser: `/`
- API: `/api/v1/*`
- OpenAPI: `/api/docs` and `/api/openapi.json`
- execution: `/api/v1/registry/*`
- validation: `/api/v1/validation/*`

Unversioned `/api/*` endpoints are compatibility aliases. They share the same
runtime and persistence but are not the interface for new clients.

## Fragmentation found

| Surface | Previous behavior | Delta / risk | Disposition |
| --- | --- | --- | --- |
| Supported services app | Application services, validation, registry, and static files | Missing inventory CRUD, import, analysis, and console sessions from the versioned API | Added canonical operator API under `/api/v1` |
| `purplesploit.api.server` | Separate module-global `Framework`, database, REST routes, and C2 runtime | State split from the supported app; unique legacy routes; arbitrary shell and scan handlers bypassed the registry broker | No installed entry point or interactive launcher uses it; functionality maps to the supported app or broker |
| `purplesploit.web.dashboard` | Separate Jinja application and model database | A third state store and an unrelated dashboard implementation | Retained only as import-time compatibility; not an installed or linked surface |
| Static multipage portal | Several HTML files with independent scripts and route assumptions | Duplicate navigation, stale versions/docs links, inconsistent errors, and features absent from the running backend | Replaced root with a single-page console; older static files remain compatibility assets |
| CLI/TUI `webserver` | Launched `purplesploit.api.server:app` | Starting the server from the terminal produced a different product and database | Both now build the supported application directly |
| Registry diagnostic CLI | Built a partial registry independently | Capability count could differ from web/CLI/TUI | Routed through `build_full_registry()` |
| Validation | `SECRETS-SCAN` depended on per-surface flags | Capability silently missing in web and TUI | Every surface now uses the full shared registry |

## Functional defects reproduced and fixed

1. The supported dashboard made calls to unversioned routes that were not mounted
   by the supported application. The result was a visually present but partly
   non-functional product. Compatibility aliases now adapt these calls to the
   shared runtime, and the new console calls only `/api/v1`.
2. Inventory had no canonical versioned CRUD surface. Targets and credentials now
   support create/read/update/delete, use the same `Framework` database as every
   other surface, and never serialize password or hash material.
3. Nmap XML import existed only in the legacy server. It is now a bounded,
   multipart `/api/v1/imports/nmap` operation on the shared framework.
4. CLI/TUI `webserver` started the legacy app. They now start the supported
   composition root, with local insecure binding and token-required remote binding.
5. The old client advertised `/api/execute` and `/api/scan/nmap`, neither of which
   existed in the supported server. Capability execution is now exclusively
   prepare-then-run through `/api/v1/registry`; this preserves broker validation,
   auditability, and policy controls.
6. The new browser forms initially referenced `event.currentTarget` after an
   asynchronous request. Browsers clear that property after the dispatch stack,
   causing successful submissions to throw while resetting the form. Each handler
   now captures its form before awaiting.
7. The registry returns `surfaces` as a count map, while the first console renderer
   assumed an array. The renderer now normalizes the documented response shape.
8. Page titles inherited navigation icon text, and the global connection pill
   could remain at “Connecting” outside Overview. Titles are derived from view IDs,
   and successful API calls establish the connected state globally.
9. Several legacy pages carried stale version strings, broken API documentation
   links, brittle error parsing, and incomplete C2 terminal behavior. Compatibility
   pages were corrected, while the unified root removes these duplicate paths from
   normal navigation.
10. Target updates could retain `subnet` status after conversion to a host, and
    credential metadata edits could erase hidden secrets. Target status is
    recalculated safely, and omitted secret fields are preserved.

## Canonical route map

| Legacy concept | Canonical route / replacement |
| --- | --- |
| `/api/stats/overview` | `/api/v1/overview` |
| `/api/targets*` | `/api/v1/targets*` |
| `/api/credentials*` | `/api/v1/credentials*` |
| `/api/services*` | `/api/v1/services` |
| `/api/exploits*` | `/api/v1/exploits` |
| `/api/analysis/{target}` | `/api/v1/targets/{target}/analysis` |
| `/api/upload/nmap` | `/api/v1/imports/nmap` |
| `/api/c2/command` | `/api/v1/console/command` |
| `/api/c2/sessions` | `/api/v1/console/sessions` |
| `/api/c2/modules` | `/api/v1/modules` and `/api/v1/registry/capabilities` |
| `/api/execute` | `/api/v1/registry/prepare` then `/api/v1/registry/run` |
| `/api/scan/nmap` | Nmap capability through the registry broker |
| Legacy workspaces | `/api/v1/assessments` and `/api/v1/workflows` |
| Legacy dashboard HTML pages | `/` with hash-routed workspaces |

## Browser walkthrough

The application ran from an isolated temporary data directory with no API token
and was exercised through a real Chromium tab at desktop and 390 x 844 mobile
viewports. Browser console errors and warnings were checked after the pass: none.

| Workspace | Actions verified |
| --- | --- |
| Overview | Counts, health for all supported surfaces, connection state, responsive layout |
| Inventory | Create/list/analyze target; create/list secret-redacted credential; service empty state; Nmap importer controls |
| Capabilities | All capabilities; surface counts; capability detail; parameter preparation through the broker |
| Validation | 25 selected, registered, and recipe-verified techniques; gate and technique table |
| Assessments | Create and list a loopback assessment |
| Findings | Create and list a medium-severity draft finding |
| Workflows | Saved-workflow empty state and six templates |
| Jobs | Application and registry job empty states |
| Reports | Finding/graph statistics; JSON report generation into the isolated directory |
| Extensions | Plugin state, seven integrations, and import adapters |
| Terminal | `info` command, output rendering, and isolated database path |
| Mobile | Navigation drawer, content reflow, forms, tables, and focus behavior |

The CLI help, registry list/explain, validation IOC JSON, report/playbook help, TUI
startup/help/exit, and full-registry construction were also exercised. The
6 December continuation expanded normalized operation registration; registry
construction now returns 489 unique capabilities.

## Safety boundary for the initial pass

The walkthrough intentionally did not execute offensive or network-active
capabilities, install a plugin, contact a third-party integration, or store a real
credential. Broker preparation and all non-destructive UI/API actions were tested;
network-active modules remain covered by unit/integration contracts and require an
operator-selected target and explicit run action.

## Live continuation — 06 December 2026

With explicit authorization and GOAD VM snapshots in place, a fresh real-browser
walkthrough and network-active runtime matrix covered the supported console plus
all 49 underlying module families. The catalog visibly reports 489 entries and
preparation succeeded for all 489. Desktop and 390×844 mobile layouts, navigation,
capability filtering/details, validation inventory, and Terminal execution were
rechecked. The final browser console contained no warnings or errors.

The walkthrough found one additional visual regression: Terminal's automatic
input focus scrolled the active workspace under the sticky header after navigation
or a deep-link reload. Focus now uses `preventScroll`, history restoration is
manual, and the workspace origin is reasserted on the next animation frame. A
post-fix screenshot showed both the top-bar title and full workspace heading with
`scrollY == 0` at desktop and a clean responsive layout at 390×844.

The final closeout gate passed 8,411 tests with 1 expected skip and no failures.
A live post-fix parity probe prepared all 489 capabilities through the supported
web API and confirmed that the CLI listed the identical 489 capability IDs.

## Compatibility retirement

`purplesploit.api.server`, `purplesploit.web.dashboard`, and the older static pages
remain importable so existing downstream code does not break in a patch release.
They are not installed entry points, not launched by CLI/TUI, and not linked from
the console. A future breaking release can remove them after a documented
deprecation window; until then, regression tests ensure their aliases read and
write the same supported backend rather than creating another one.

## Canonical context and persistence closeout — 06 December 2026

The validation, registry, supported web API, compatibility routes, diagnostic
CLI, and TUI now resolve through `RegistryRuntimeFactory` over the same framework
database. `FrameworkCredentialStore` is the canonical validation adapter; legacy
JSON credential stores remain available only through explicit compatibility
arguments. Recovered password, NT hash, AES key, ccache, and PFX materials retain
their private storage semantics while public inventory endpoints expose stable
account references and material-specific selectors only.

The browser capability workspace is server-owned. It persists the selected
capability, target/account selectors, non-secret validation configuration,
non-secret capability inputs, background choice, and last public result. It
rejects unknown fields, strips secret parameters, and never persists a destructive
authorization checkbox. A real Chromium run verified persistence across both page
refresh and process restart, including a successful DCSync result.

The closeout browser pass also verified that credentials recovered by DCSync,
NTDS, SAM, and LSA appeared immediately as selectors and in Inventory without any
secret serialization. A normalization migration removed duplicated qualified
labels and folded the `ESSOS` NetBIOS alias into `essos.local`; the live store ended
with 21 identities and 36 retained materials.

Nine validation capabilities now have live GOAD public-proof comparisons across
web, CLI, and TUI: LAPS, SECRETS-SCAN, SAM-DUMP, LSA-DUMP, NTDS-DUMP,
DPAPI-BACKUP-KEY, DCSYNC, SHARE-LOOT, and SIGNING-RELAY. All 65 validation forms
prepare on each surface, and all 489 registry capabilities remain catalogued by
the shared backend. Capabilities requiring ADCS-specific vulnerable templates,
delegation state, external listeners, third-party API keys, or operator binaries
remain prerequisite-bound; they were not relabeled as successful.

The final gate passed 8,426 tests with 1 expected skip and no failures. A
20-process shared-database/plugin-state startup stress test passed 20/20 after
removing no-op migration writes and replacing the fixed plugin temporary filename
with unique atomic writes.

## Live unified-console closeout — 09 December 2026

The canonical console now exposes **487** exact capabilities on the same registry
used by CLI and TUI. The earlier 489 count included two normalized duplicates and
is superseded. A real browser pass covered Overview, Inventory, Capabilities,
Validation, Findings, Jobs, Reports, Terminal, and the Ligolo WinRM/SMBExec/SSH
deployment forms with no console warnings or errors.

Validation now merges registry-only validation capabilities into its dedicated
table, so `validation/SECRETS-SCAN` is visible and opens through the same prepared
capability form. Its shared target and material-specific credential context
survives refresh and feeds the registry runtime directly.

Privilege-escalation findings are no longer terse table rows. The immediate result,
durable finding store, assessment export, and Findings workspace share one
allowlisted presentation: technique, exact verification command, detailed check
procedure, expected signal, observed evidence, affected hosts, remediation, and
references. Existing coded findings receive the same projection on read, so the
632-record live dataset became actionable without rerunning hosts.

Report generation was exercised through every browser button. PDF source omits
duplicated raw record blobs while retaining actionable evidence, and all report
buttons disable while one report is running. JSON, Markdown, HTML, PDF, and XLSX
artifacts were generated successfully from the exhaustive dataset. The graph view
is reconstructed from durable execution observations after process restart.

Final gate: **8,528 passed, 1 expected skip, 0 failed** in 455.61 seconds, plus
clean Ruff, Python compilation, JavaScript syntax, and diff-whitespace checks.
