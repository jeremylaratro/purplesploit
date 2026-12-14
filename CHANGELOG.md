# Changelog

All notable changes to PurpleSploit will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [8.9.0] - 2026-12-14

### Added
- **`purplesploit-cli ad-auto` — one-command BloodHound escalation analysis.** Point it at a
  BloodHound collector zip, directory, or JSON file(s) with no other flags and it ingests the data,
  auto-finds every escalation path to a high-value target, and writes a single **self-contained HTML
  report** (offline; no external scripts/fetches) with the attack graph, ranked paths, per-step
  `registry run` commands, and a plain-English "why this works" for each step — plus `graph.json` /
  `paths.json` / `playbooks.json`. With no `--owned` it analyzes from **all principals** (and prints
  a note that `--owned <SID|name>` focuses the analysis); `--owned`/`--target` scope it. BloodHound
  `owned`-marked principals are used as the start-set when present.
- New building blocks: `validation.ad_search.find_escalations(auto_start=...)` (all-principals start
  set), `validation.ad_explain` (deterministic, secret-free step/path explanations), and
  `interop.ad_report.render_report` (the self-contained HTML renderer, all AD-derived text
  HTML-escaped and all command values shell-quoted).

## [8.8.0] - 2026-12-14

### Added
- **AD escalation analysis now ingests delegation and SID-history edges.** The BloodHound importer parses the previously-dropped SharpHound fields `AllowedToDelegate`, `AllowedToAct`, `HasSIDHistory`, and `DumpSMSAPassword` into typed graph edges (guarded/forgiving on malformed input), and the transition catalog maps them, so constrained/RBCD delegation and SID-history escalation paths are now findable.

### Changed / correctness
- **`AllowedToDelegate` is automatable protocol-transition only when the source actually has protocol transition** (`trustedtoauth`). Without it the edge is still a compromise but manual + inferred — matching the engine's own delegation probe, instead of labeling every constrained-delegation edge a push-button any-user compromise.
- **SID history grants authorization, not the target's key.** The escalation search now distinguishes a key arrival (you hold the principal's key/host) from an authorization-only arrival (a group-membership or SID-history carry): a SID carry can traverse SID-gated edges (group membership, ACL rights, local-admin-by-SID) but not key-requiring ones (delegation, sessions, sMSA dump, a second — non-transitive — SID-history hop). This removes false `fully_automatable` paths.
- **Foreign/uncollected SID-history principals are no longer dropped** — an unresolved SID (incl. SharpHound `Base` and bloodhound-python `Properties.sidhistory`) becomes a placeholder so a cross-domain Enterprise/Domain-Admins SID in `sidHistory` is still classified and reachable; cross-domain carries are marked `inferred` (SID filtering). Delegation/act/sMSA/SID-history endpoints are type-constrained to real principals, and Tier-0 RID classification requires a valid SID shape.
- Implemented cross-family (Codex Daybreak Blue) from an Opus plan; cyber-reviewed across families (Mythos + Codex), with the correctness fixes above landed from those reviews.

## [8.7.1] - 2026-12-13

### Security
- **AD ingestion no longer leaks value-borne secrets.** Redaction was key-name-only, and the aranum overlay stored the whole attribute bag (URL userinfo, banners, GPP `cpassword`, finding `line`s) on the service node; `sanitize_graph` stripped raw keys from metadata only. Now: the overlay stores an allowlisted safe subset (no raw bag); `sanitize_graph` strips raw keys from node **and** edge properties too; `redact` scrubs credentials embedded in string values (URL userinfo, `cpassword`/`password:`/`pwd=`) and covers more key families; the allow-exact value check rejects hex/base64 (NT/AES) shapes. (Found by the multi-model Claude audit.)

### Fixed
- **BloodHound↔ldapdomaindump join** was broken — `adopt_existing()` ran after the LDAP importers, so same-SID principals duplicated. It now runs immediately after the BloodHound import, before the LDAP importers.
- **`run_playbook` fail-closed hardening**: a broker without a verifiable `.registry` now runs nothing; `confirmed_steps` requires a real `int` index (`True`/`False`/floats are rejected — `0 in {False}` trap); the capability-id check uses `fullmatch` (rejects a trailing newline); step status is read from the real `PublicJobResult` shape so `on_fail: stop` fires.
- **Identity**: a SID-less record (e.g. an aranum host by FQDN+IP) no longer bridges two machines that carry different SIDs.
- **Classification** reads alias SIDs (where ldapdomaindump/bloodyAD keep them) and the BloodHound `isdc` key, and includes RID-500/502.
- **Web**: the playbook page escapes a non-array `steps.length`; the suggested run-commands are shell-quoted and use the correct `--target` form; the `ad-ingest -o` graph is now classified before writing so the attack-path page colours owned/target nodes, and path highlighting matches by node id (not display label).

### Known limitations / deferred (see docs/reviews/AD-ENGINE-CLAUDE-AUDIT-13DEC2026.md)
- The attack-path page and the playbook **tasker** are a viewer/editor that load the `ad-ingest` JSON and show per-step run commands; they do **not** execute from the browser (no live `/ad/*` endpoints yet; `run_playbook` is a Python API). Earlier S3/S5 wording overstated this.
- Control-only rights (`WriteDacl`/`WriteOwner`/`Owns`) are reported as findings but are not yet traversed via a follow-on self-grant step; ADCS/ESC, delegation, coercion/relay, and node-fact Kerberoast/ASREP ingestion remain the prioritized backlog. These are design decisions awaiting owner sign-off.

## [8.7.0] - 2026-12-13

### Added
- **AD analysis engine — escalation analysis, visualization, and playbooks (S2-S5).** On top of the S1 canonical graph:
  - **Context-driven escalation analysis (S2):** a versioned AD transition catalog (fact → derived-transition with prerequisites, effect, three-valued automation `automatable`/`manual_actionable`/`advisory`, confidence, cost), a classification pass (independent `controlled` / `high_value` / `operator_target`), and a multi-source cost-ranked capability-state search that identifies escalation paths from an owned principal to any high-value user/computer/service. Corrected AD semantics (`Owns`→WRITE-DACL, `GenericWrite` by target class, `GetChanges`∧`GetChangesAll`→DCSync, `AllowedToAct`→RBCD-S4U). Reachable via `purplesploit-cli ad-ingest --controlled <sid> [--target <sid>] --escalations paths.json`.
  - **Attack-path visualization page (S3):** `/static/ad-attack-paths.html` — a self-contained, offline SVG graph viewer that renders the merged graph and highlights ranked escalation paths (owned/target/path styling), loading the `ad-ingest` JSON.
  - **Playbook recommender, editor, and tasker (S4/S5):** a playbook schema + recommender (escalation path → runnable DAG of `validation/<TECHNIQUE>` steps; structural steps skipped, manual steps listed, never auto-executed), a file store, a broker-backed executor that makes one fresh gated `ExecutionBroker` call per step (no blanket confirmation), `--playbooks playbooks.json` CLI output, and `/static/ad-playbooks.html` to view/edit/create playbooks and show the per-step run commands.

## [8.6.0] - 2026-12-13

### Added
- **Active Directory analysis engine — ingestion layer (S1).** One canonical AD attack graph built from four sources: BloodHound (CE/legacy), **ldapdomaindump**, **bloodyAD** (`--json` objects or `--bh` BloodHound zip), and **aranum network-enum** as the host/service overlay. A canonical SID/FQDN identity index joins the same machine across sources (so aranum host facts — SMB signing, LDAP/LDAPS, ADCS web enrollment/ESC8, MSSQL, Kerberos, WebClient/coercion — attach to the BloodHound/ldapdomaindump computer instead of a duplicate). UAC-derived escalation flags (AS-REP, unconstrained/constrained delegation), SPN presence, and the extended BloodHound edge taxonomy (`EdgeType`) are carried. All ingested values pass a secret allowlist + recursive redaction, and a final redaction net covers serialization (no LAPS/gMSA/hash/key material reaches the graph, web, or logs). Reachable via `purplesploit-cli ad-ingest`. Facts carry source + confidence; missing data is `unknown`, never "safe". Implements the peer-reviewed design in `docs/plans/PLAN-AD-ANALYSIS-ENGINE-DESIGN-13DEC2026.md`.

## [8.5.1] - 2026-12-12

### Changed
- **Clear, recoverable error when `validate run` is given an unknown technique.** Previously a
  typo (e.g. `KERBROAST`, or `ADCS-ESC14-C-USR`) fell to argparse's default dump of all ~60
  technique names with no guidance. Now the error names the bad value, offers the closest real
  techniques ("Did you mean: KERBEROAST, TARGETED-KERBEROAST?"), and points at `run --list`
  (full catalog) and `run <TECHNIQUE> --explain` (one technique's parameters) — both of which
  need no connection or credentials. Technique names remain case-insensitive.

## [8.5.0] - 2026-12-12

### Added
- **aranum enumeration now RUNS on the stock surfaces (live enum).** `aranum/network-enum` previously returned a `ran:false` stub on the CLI/TUI/web console because no runner was injected; it now falls back to a default runner that drives the **vendored** aranum orchestrator (or the installed `aranum` CLI when present). The runner executes both stages — `auto-enum.sh` (raw enumeration) **then** `report.py` — and verifies the advertised `findings.json` exists before reporting completion, so `findings_ref` always points at a real artifact. The `-p` password stays in the private argv only; the public envelope is still coded status + the registry-owned findings path.
- **Manifest-driven enum capability generation (automatic aranum parity).** One registry capability per aranum dispatcher (`aranum/enum/<service>`, ~81) is generated from the vendored `dispatchers.json` + `service-metadata.json`, mapping service metadata (risk, requires_opt_in, requires_auth, dispatcher, phases) into the capability spec. Each generated capability runs read-only, scoped to its one service via `auto-enum.sh --only`. A new aranum dispatcher now appears in purplesploit with no code change; a malformed/absent manifest degrades to the orchestrated `network-enum` capability rather than breaking registry construction. Implements the full model in `docs/adr/ADR-ARANUM-PURPLESPLOIT-SEPARATION-11DEC2026.md`.

### Fixed
- **Live enum no longer reports a false `complete`.** The default runner now converts a non-OK enum/report exit code (enum tolerates `0`/`4`; report tolerates `0`/`1`), a timeout, a launch error, or an absent `findings.json` into a coded `error` envelope (`ran:true`) instead of claiming `complete`. (Cross-family review finding.)
- **Malformed aranum manifest can no longer break registry construction.** Capability generation validates manifest shapes (a present-but-`null` `dispatchers`/`services`/`defaults` no longer raises), coerces dispatcher names to strings before de-duplication (so `7` and `"7"` collapse to one capability id instead of colliding at registration), and skips a bad record without dropping the rest. (Cross-family review finding.)

## [8.4.0] - 2026-12-11

### Changed
- **Re-vendored aranum 0.34.0 -> 0.36.0** (upstream `3a60a3c`) so purplesploit's `aranum/network-enum` runs aranum's current dispatcher set. Adds 5 new service dispatchers (**giop, irc, jsonrpc, voisus, xmlrpc**; 76 -> 81) plus the 0.35.x/0.36.0 detection improvements (Prometheus/JMX, Nexus, Cassandra 4.x, Kubernetes 401, Mongo client-less, MySQL 8.4) and new network modules. The read-only privesc subset is unchanged (SHA-pinned allowlist verified intact; the changed `creds-hunt.sh` and new `key-harvest.sh` are inert, not in the subset).

### Added
- **Dispatcher-manifest parity gate** (`tests/unit/registry/test_aranum_manifest_parity.py`) pins the vendored dispatcher set + `tool_version` + `VERSION`, so any future re-vendor that changes which aranum features purplesploit exposes is a visible, reviewed delta instead of silent drift.
- **ADR: aranum/purplesploit separation of concerns** (`docs/adr/ADR-ARANUM-PURPLESPLOIT-SEPARATION-11DEC2026.md`) — recommends aranum = enumeration/detection engine, purplesploit = validation/foothold/proof + single console, with enum parity made **automatic by generating registry capabilities from aranum's published `dispatchers.json` + `service-metadata.json` manifest** (the manifest aranum already publishes "for purplesploit"). Roadmap: make the enum path actually run on stock surfaces, manifest-driven capability generation, and an exploit manifest for the foothold lane.

## [8.3.2] - 2026-12-09

### Security
- **Exhaustive line-by-line review of the v8.3.0 merge fixed 10 of 12 HIGH findings.** Full
  per-area review of the merged diff (`11cb1d3..c459f5c`) found and remediated: smbclient
  (`REMOTE_PATH`) and PowerShell (`LIGOLO_SERVER`) command injection in the deploy modules;
  recovered-secret leakage into history/reports (classifier now covers
  `plaintext`/`hashes`/`sam_hashes`/`ntds_hashes`/`lsa_secrets`); report JSON exporting
  credential bearer material (AES/ccache/PFX); `add_credential` erasing stored secrets with
  `None` (now `COALESCE`); `creds add`/`clear` using a different store than runs (now the
  canonical `framework.db`); a realm-inference merge that destroyed distinct credentials;
  module-scaffold path traversal; a `0644`→`0600` TOCTOU on aranum evidence; the TUI web
  launchers ignoring an explicit `PURPLESPLOIT_SECURE`; and a registry path leaking
  background scans past timeout/cancel. See `docs/security/MERGE-REVIEW-REMEDIATION-09DEC2026.md`.
- Three findings are deferred to focused follow-ups to avoid regressing tested behavior
  (fleet per-candidate timeout budgeting; module background-job handle tracking; and
  reconciling the `creds` CLI vs run store-selection models); one (ligolo `-ignore-cert`)
  is accepted as standard lab usage. All tracked in the remediation doc.

## [8.3.1] - 2026-12-09

### Security
- **Console session frameworks now inherit the supported app's plugin-security posture.** `portal_compat.PortalRuntime.session_framework` built a bare `Framework()` (defaulting to `strict_security=False`, no trust store), so a console session could auto-import unsigned local plugins into the service process, bypassing the trust store the supported application enforces. Session frameworks now inherit `strict_security`, the trust store, and the plugin directories from the configured framework.
- **AES keys no longer leak through the console.** The secret-option classifier omitted `AESKEY`/`AES_KEY` (a real Impacket option) and `safe_options` ignored explicit `secret`/`sensitive` option metadata, so an AES key set in a console session was echoed in `show options`, retained in history, and exposed via the console session JSON. The classifier now covers AES keys and honors explicit secret metadata, masking the value across show-options, history, and session serialization.

## [8.3.0] - 2026-12-09

Web-console unification + live GOAD surface verification (builds on v8.2.0).

### Added
- **One supported web composition root, one API, one console.** The canonical web
  surface is `purplesploit.services.server.build_application()` serving a single-page
  operator console at `/`, the versioned API under `/api/v1/*` (OpenAPI at `/api/docs`),
  execution via `/api/v1/registry/*`, and validation via `/api/v1/validation/*`. New
  modules: `operator_api`, `execution_alias`, `portal_compat`, `registry_runtime`,
  `privesc_presentation`; new single-page `web/static/js/console.js` + `console.css`.
- **Canonical operator API** — inventory CRUD, import, analysis, and console sessions
  added under `/api/v1`, all sharing one `Framework` database/session and the one
  execution registry/broker. Unversioned `/api/*` endpoints are retained as
  compatibility aliases over the same runtime (not the interface for new clients).
- Extensive new test coverage (operator console, supported portal, execution aliases,
  privesc presentation, canonical source/sinks, module-catalog integrity, default-store
  parity, legacy-run broker alias).

### Fixed
- The supported dashboard previously called unversioned routes the supported app did
  not mount (a visually present but partly non-functional console); all surfaces now
  build the supported application directly and share one state store and the broker.

### Verified
- **Live GOAD surface verification** (`docs/GOAD-LIVE-SURFACE-VERIFICATION-05DEC2026.md`):
  web/cli/tui + legacy exercised against the GOAD lab — shared inventory (5 hosts / 49
  services), registry catalog parity (489 identical capabilities), schema preparation,
  nmap import/parse, and broker execution all pass. Audit:
  `docs/WEB-CONSOLE-UNIFICATION-AUDIT-05DEC2026.md`.
- Full `tests/unit` suite green at **8268 passed, 1 skipped**.

## [8.2.0] - 2026-12-03

### Fixed
- **Web portal no longer 403s/401s by default.** `purplesploit-web` now runs **insecure by default** (no token, no Origin/CSRF guard) regardless of any `PURPLESPLOIT_API_TOKEN` lingering in the environment; previously a stray token silently flipped it to secure mode and the dashboard's own requests were rejected (401 with no token, 403 "Origin is not allowed" with a token from a non-allowlisted host). Authentication is now strictly opt-in via `--secure` (which still requires a ≥16-char `PURPLESPLOIT_API_TOKEN`).
- **Insecure mode disables CORS entirely.** When running insecure, the web app now reflects any `Origin`, allows any method/header and credentials, and answers preflight (`OPTIONS`) — so a browser on any origin can drive the dashboard/API with no cross-origin blocking. Secure mode keeps the strict `ApplicationSecurity` Origin guard (no wildcard CORS).

### Changed (breaking)
- **Exactly three entry points.** The seven deprecated console-script aliases (`purplesploit`, `purplesploit-validate`, `purplesploit-report`, `purplesploit-playbook`, `purplesploit-api`, `purplesploit-legacy-api`, `purplesploit-validate-web`) and the `_deprecated` shim module are removed. The surface is now only `purplesploit-web`, `purplesploit-cli`, and `purplesploit-tui`. All former alias functionality remains reachable through the three primaries (`purplesploit-cli validate|report|playbook|registry`; the web portal serves the full services API).
- **One shared registry across all surfaces.** Web, CLI, and TUI now build their capability registry through a single `build_full_registry()` factory over one `ExecutionBroker`, instead of each hand-picking `include_*` flags. This closes a real parity gap: `validation/SECRETS-SCAN` was previously reachable only from the CLI (the web and TUI omitted `include_secrets_scan`). Every capability (incl. aranum enum, fleet-privesc, SECRETS-SCAN) is now exposed identically by all three.

### Added
- `test_surface_parity.py` — contract test asserting web and CLI expose the full shared capability set and that all three surfaces build through `build_full_registry` (no hand-picked flags).

## [8.1.4] - 2026-12-03

### Verified
- **MANSPIDER network-share crawling confirmed live end to end.** The `validation/SECRETS-SCAN` manspider adapter was driven through the real registry with the real `SubprocessRunner` against a live SMB share: `manspider` crawled and looted 5 files, the content scanner reported 3 findings (`aws_access_key_id`, `password_assignment`, `dotenv`), and the result was `status: complete` with a secret-free public envelope (opaque `hits`/`loot_ref`). Recorded in the UX closure doc Part I, with the AD-lab boundary stated.

## [8.1.3] - 2026-12-03

### Fixed
- **Kali release bundle is now relocatable regardless of the caller's shell.** The bundle builder (`scripts/build-kali-release.py`) strips `PYTHONPYCACHEPREFIX` and `PYTHONDONTWRITEBYTECODE` from the venv-build subprocess env via a new `_clean_subprocess_env` helper. Previously an inherited `PYTHONPYCACHEPREFIX` redirected the built venv's `.pyc` into an out-of-tree mirror whose `RECORD` paths re-embedded the scratch build directory, tripping the "no temporary build path" relocatability scan. A unit test asserts the strip.

### Added
- **`REGISTRY-OPERATOR.md`** — operator guide for the `purplesploit-cli registry list|explain|run` command group (the shared capability registry driven through one broker, at parity across CLI/TUI/web); linked from the docs index.
- **UX closure doc Parts F–H** — post-fix per-command ease-of-use ratings (every validate command now rates "good"), end-to-end run verification of the three entry points and the registry, and the MANSPIDER arm's-length wiring.

## [8.1.2] - 2026-12-03

### Added
- **CLI → guide pointers** — `discover`, `run`, and `autopwn` help now end with a `FULL GUIDE: docs/<CMD>-OPERATOR.md` pointer so the narrative walkthroughs are reachable from `--help`, not only on disk. A command with no guide omits the pointer (enforced by test).

### Changed
- **`AUTOPWN-OPERATOR.md` rewritten** to the same 7-section structure as the discover/run guides (purpose, when-to-use, inputs, workflow, worked examples, output/proof, safety), preserving every verified flag and the retention / proof-only cleanup contract.
- **UX closure record extended** (`docs/ux/VALIDATE-SURFACE-UX-CLOSURE-03DEC2026.md`, Part F) — full review coverage confirmed against the live CLI; documents that the lone `test_kali_release_bundle` failure is a `PYTHONPYCACHEPREFIX` test-harness artifact (the builder is correct and unmodified), and the full `tests/unit` suite is green under the corrected invocation.

## [8.1.1] - 2026-12-03

### Added
- **Command-level operator guides** — `DISCOVER-OPERATOR.md` and `RUN-OPERATOR.md`: the long-form companions to the in-CLI `--help`/`--explain`, covering each command's purpose, when to use it vs. the siblings, inputs, workflow, worked examples, output/proof, and safety.
- **`docs/README.md` index** — groups the validate command surface, integration backends, per-technique guides, and UX records so a first-time operator can find the right command and its guide.
- **Validate-surface UX closure record** (`docs/ux/VALIDATE-SURFACE-UX-CLOSURE-03DEC2026.md`) — closes the 03DEC UX review: each finding mapped to its implemented fix with `file:line` and measured before/after (`run KERBEROAST --help` 170→83 lines; goal-grouped root help; `run --list`/`--explain`; proposals print copyable `[id]`+command), plus the broader UX improvements delivered and remaining enhancement ideas.

### Verified
- `AUTOPWN-OPERATOR.md` reconciled against the live CLI (`--execute`, `--scope`/`--scope-domain`, `--max-hops`/`--max-time`, `--retain-access`/`--proof-only`, `--as-cred`); no stale flags.

## [8.1.0] - 2026-12-03

### Added
- **Hybrid discover** — `discover --aranum` runs the native IOC25 technique probing *and* aranum's full recursive enumeration (auto-enum + iterative-enum passes), merging coded aranum findings into a separate, de-duplicated section (requires `--nmap` or `--findings-json`; discover never starts its own nmap).
- **`purplesploit-cli registry`** — `list` / `explain` / `run` over the shared execution broker, bringing the CLI to parity with the TUI and web; fleet-privesc, secrets-scan, and aranum capabilities are now runnable from all three surfaces.
- **Operator guides** for the new integrations: FLEET-PRIVESC, SECRETS-SCAN, MANSPIDER, ARANUM-ENUM.

### Fixed
- **auto-enum robustness** — the aranum enumeration path is now fail-closed: subprocesses are bounded (process-group kill on timeout), and a non-zero exit / timeout / missing / empty / malformed artifact yields a coded inconclusive result instead of a dangling findings path, a crash, or a fabricated finding.

## [8.0.0] - 2026-12-03

### Changed (breaking)
- **Console entrypoints consolidated to 3 commands**: `purplesploit-cli`, `purplesploit-tui`, `purplesploit-web`. The former `purplesploit`, `purplesploit-api`, `purplesploit-legacy-api`, `purplesploit-report`, `purplesploit-validate`, `purplesploit-playbook`, and `purplesploit-validate-web` remain for one release as deprecated aliases that print a warning and forward.

### Added
- **Unified capability registry / routing engine** — one `describe()/prepare()/submit()` contract over both the module framework and the IOC25 validation engine, with an enforced secret-safe public/private boundary; the CLI, TUI, and web all drive the same registry (new capabilities appear on every surface automatically).
- **Web backbone + execution broker** — a single composition root with engagement-policy / authorizer / destructive-confirmation gates; insecure-by-default web portal with opt-in `--secure`.
- **aranum vendored** under `purplesploit/` (wheel-safe) exposing network-enum and single-host privesc-enum as registry capabilities.
- **Fleet privesc-audit engine** (`aranum/fleet-privesc`) — audits 100+ hosts over SSH/WinRM, de-duplicated and severity-ranked so signal isn't drowned in noise.
- **Unified secrets scanner** (`SECRETS-SCAN`) over mounted-share, SSH, and WinRM, with an optional MANSPIDER SMB content-spider backend; proof.v1 secret-free.
- **CLI / TUI / web parity** — registry catalog browsing, `run --list` and `run <TECH> --explain`, and parameter/credential forms on every surface.

### Fixed
- `discover --proposals` now prints each proposal's id and a copyable `run ... --proposal <id>` command (the documented follow-up path was previously a dead-end count).
- SHARE-LOOT mount usability (sudo-elevated mount, repeatable `--share-local-path`) and SMB mount hardening; web auth/origin handling; and 10 TUI console bugs.

### Security
- Secrets never enter receipts, logs, or HTTP responses across the registry, broker, and every scanner transport; hardened mount/scan containment (TOCTOU, symlink, argument-injection); AGPL MANSPIDER incorporated at arm's length (subprocess-only, optional extra).

_Releases 7.0.0–7.6.0 were interim and are omitted here; see the git history and PRs #334–#346._

## [6.9.0] - 2026-01-29

### Added
- **Comprehensive Business Logic Test Suite**: Added 155 new tests to improve test coverage and validate core functionality
  - User workflow tests (42 tests): go command navigation, quick command execution, targets range operations
  - Session state consistency tests (48 tests): session state integrity, index consistency, export/import functionality
  - Error recovery tests (33 tests): error handling patterns, transaction rollback, input validation
  - Operation execution tests (32 tests): module operation execution flow and lifecycle
- All 3,835 unit tests passing with enhanced coverage of core session management and UI command systems

### Changed
- Enhanced database.py error handling and session management (56 line changes)
- Improved UI command test fixtures and mocking strategies across test suite (640+ line changes)
- Enhanced XLSX reporting test coverage with comprehensive test suite (516 new lines)

### Fixed
- Resolved test fixture issues in UI command tests for better mock isolation
- Improved mock isolation in shell command tests to prevent cross-test contamination

## [6.8.2] - 2026-01-23

### Fixed
- **Phase 2 Test Fixes**: Resolved 19 failing tests in UI commands test suite (74% total issue resolution)
  - Fixed FindingsCommand tests (12 tests) by converting dict access to object attributes in mock findings
  - Fixed WorkflowCommand tests (6 tests) by pre-assigning internal manager references before method calls
  - Fixed PluginCommand tests (7 tests) by correcting method names and mock structure for plugin operations
  - Added `create_mock_finding()` helper function for consistent test fixture creation
  - Updated integration tests (module_chaining, persistence, workflow) for compatibility with current architecture
  - Test suite improvements: 3,464 → 3,571 passing tests (+107), failures reduced from 205 to 54 issues

### Changed
- **Documentation Cleanup**: Removed outdated planning documents from python/ directory
  - Deleted IMPLEMENTATION_PLAN.md, SPRINT_PLAN.md, and TEST_IMPROVEMENT_PLAN.md
  - Consolidated documentation in docs/ directory with dated filenames per project standards
- **Documentation Organization**: Added comprehensive test fix documentation in docs/ directory
  - Created TEST_FIX_PLAN-23JAN2026.md and TEST_FIX_PLAN_PHASE2-23JAN2026.md
  - Added UNIT_TESTING_PLAN-23JAN2026.md and DOCUMENTATION_AUDIT-23JAN2026.md

## [6.8.1] - 2025-11-28

### Fixed
- **Module Discovery**: Fixed critical bugs preventing modules from being registered during startup
  - **Framework Registration**: Module discovery now properly filters out imported classes vs. classes defined in the module file
    - Added `obj.__module__` check in `_register_module()` to ensure only locally-defined classes are registered
    - Resolves module registration conflicts when modules inherit from other modules
  - **Nmap Module Imports**: Fixed missing typing imports causing all nmap modules to fail
    - Added `from typing import List, Dict, Any` to nmap.py (line 10)
    - All nmap variant modules (fast, aggressive, stealth, comprehensive, no_ping, udp) now load correctly
  - **Nmap Parser Import**: Fixed incorrect relative import path
    - Changed `from ..core.module import BaseModule` to `from purplesploit.core.module import BaseModule`
    - nmap_parser module now loads without errors
  - **Result**: All 37 modules (including 8 nmap modules) now properly discovered and available for use

## [6.7.0] - 2025-11-27

### Added
- **Mobile-Friendly Web Dashboard**: Enhanced web dashboard with comprehensive responsive design
  - Added mobile breakpoints for tablets (768px) and phones (480px)
  - Navigation bar now wraps properly on smaller screens with adjusted spacing
  - Responsive grid layouts for stats cards with optimized min-widths
  - Table horizontal scrolling with touch support for better mobile browsing
  - Optimized font sizes, padding, and spacing for mobile devices
  - Service grid adapts from 150px to 90px minimum width on mobile
  - Auto-refresh indicator repositioned and resized for mobile screens
  - Container padding reduced on mobile for better space utilization
  - Improved readability with scaled-down typography on small screens

## [6.6.2] - 2025-11-27

### Fixed
- **Web Dashboard Target/Credential Display**: Fixed current target and credential not updating in web terminal context display
  - Updated session tracking to include `current_target` and `current_credential` fields
  - Modified `updateContext()` in c2-terminal.js to display current target from session
  - Target/credential context now properly updates when selected in web terminal
- **Web Dashboard Database Sync**: Fixed main dashboard showing zero targets/credentials despite data existing
  - Changed dashboard.py to use models database (db_manager) instead of core database
  - Dashboard now displays accurate counts from the shared models database
  - All dashboard routes (targets, credentials, services) now sync with API data
- **Searchsploit Exploit Discovery**: Fixed exploit discovery not working in nmap_parser module
  - Updated nmap_parser to use db_manager.add_exploit() for storing exploits
  - Added service syncing to models database for web dashboard visibility
  - Exploits now properly stored and displayed in web dashboard

### Added
- **Credential Selection UI**: Added "Use" button for existing credentials in web terminal credential manager
  - Credential manager now allows selecting existing credentials like the target manager
  - Added `useCredential()` function to execute credential selection
  - Credentials can now be selected from the list or added new

## [6.6.1] - 2025-11-27

### Fixed
- **Password Display**: Removed password censoring in credentials list - passwords and hashes now display uncensored
  - Updated `print_credentials_table()` in display.py to show plaintext passwords
  - Removed asterisk masking logic for sensitive data
- **Services Display**: Fixed nmap services table to show one service/port per row
  - Changed services table to display individual service/port combinations on separate rows
  - Host column now shows blank cells for additional rows from same host
  - Column header changed from "Ports" to "Port" for clarity
- **Target Auto-Import**: Fixed nmap discovered IPs not being added to targets list
  - Updated `process_discovered_hosts()` in nmap.py to use `framework.add_target()`
  - Discovered IPs now correctly appear in both session and database targets
  - Fixed issue where IPs were only saved to database but not to active session

## [6.6.0] - 2025-11-26

### Added
- **DOMAIN/DCIP/DNS Credential Fields**: Added domain controller IP (dcip) and DNS server (dns) fields to credential manager
  - Updated CredentialManager to support dcip and dns fields
  - Updated database models (Credential, CredentialCreate, CredentialResponse) with new fields
  - Auto-set dcip and dns values when selecting credentials in modules
- **AUTH_TYPE Option for SMB/MSSQL**: Added authentication type selection for SMB and MSSQL modules
  - Supports: domain (default), local, kerberos, and windows authentication
  - Available as AUTH_TYPE option in nxc_smb and nxc_mssql modules
  - Automatically appends appropriate flags (--local-auth, --kerberos, --windows-auth)
- **SWITCHES Option**: Added global SWITCHES option to all ExternalToolModule instances
  - Allows custom command-line switches to be appended to any module command
  - Available in OPTIONS menu for all modules using ExternalToolModule base class

### Fixed
- **Module Creator Bug**: Fixed "name 'key' is not defined" error in multi-operation module generation
  - Updated template generation to use proper variable names (opt_key, opt_val)
  - Corrected f-string escaping in generated operation methods
- **Ligolo Pivot Module**: Fixed missing operations implementation
  - Converted from old-style self.operations dict to get_operations() method
  - Module now properly displays 7 deployment operations in operation selector
  - Added missing List and Dict type imports

### Enhanced
- Credential manager modify() method now supports dcip and dns field modifications
- Credential selection auto-populates DCIP and DNS in modules that support them
- Improved modularity of authentication handling across network modules

## [6.5.0] - 2025-11-26

### Added
- **Intelligent Subnet Scanning Workflow**: Nmap now automatically discovers and adds hosts
  - Scans subnets (e.g., 192.168.1.0/24) and auto-discovers live hosts
  - Automatically adds discovered IPs with open ports to targets table with 'verified' status
  - Automatically imports all services to services table individually per host
  - Subnets remain as notation until verified via nmap scan
- **Nmap XML Import Functionality**: Import existing nmap scan results
  - New `parse <file.xml>` command to import nmap XML results
  - Web API endpoint `/api/nmap/upload` for uploading nmap XML files
  - Automatic parsing and import of discovered hosts and services
  - Full support for both CLI and API upload methods
- **Background Scanning by Default**: All nmap scans now run in background mode by default
  - Changed BACKGROUND default from "false" to "true"
  - Allows continued work while scans run
  - Parse results when complete with `parse` command

### Changed
- Nmap module now parses XML output automatically after scans complete
- Discovered hosts from subnet scans are automatically added to targets table
- Services are automatically imported for all discovered hosts
- XML output is now required and enabled by default for all scans

### Enhanced
- Added `parse_xml_output()` method to nmap module for robust XML parsing
- Added `process_discovered_hosts()` method to handle auto-import of targets/services
- Updated run() method to automatically process XML results after scan completion

## [6.4.0] - 2025-11-25

### Added
- **Enhanced Target Management**: Added range-based deletion and modification for targets
  - `targets clear` - clear all targets
  - `targets 1-5 clear` - clear targets by index range
  - `targets 1 clear` - clear single target by index
  - `targets 1 modify name=NewName ip=10.0.0.1` - modify target attributes
- **Enhanced Credential Management**: Added range-based deletion and modification for credentials
  - `creds clear` - clear all credentials
  - `creds 1-5 clear` - clear credentials by index range
  - `creds 1 clear` - clear single credential by index
  - `creds 1 modify username=admin password=newpass` - modify credential attributes
- **Web Dashboard CRUD**: Added delete functionality to web dashboard for targets and credentials
  - Created targets.html and credentials.html templates with delete buttons
  - Added POST routes for target and credential deletion
  - Added PUT endpoints in API for target and credential updates
- **Improved Subnet Handling**: Subnets now stored as-is (e.g., 192.168.1.0/24) until hosts are verified
  - Added status field to targets table ('unverified', 'verified', 'subnet')
  - Subnets no longer auto-expanded into individual IPs
  - Only verified/responsive hosts appear in main targets list
  - Added `mark_target_verified()` method for post-scan verification

### Changed
- Targets and credentials now include index numbers for easier management
- Session managers (TargetManager, CredentialManager) now support index-based operations
- Database schema updated with status field for targets
- API endpoint behavior changed: subnets are stored as-is rather than expanded

### Fixed
- Module execution endpoints properly configured in API server
- Subnet handling no longer creates hundreds of unverified target entries
- Target and credential management now more uniform across CLI and web interfaces

## [6.3.0] - Previous Release

### Added
- Persistent module defaults
- Ligolo session management
- Nmap background mode
- Project cleanup and optimization

### Changed
- Various performance improvements

## [6.2.0] - Previous Release

### Added
- Persistent module defaults
- Ligolo sessions
- Nmap background mode
- Project cleanup

### Changed
- Performance and stability improvements

## [6.1.0] - Previous Release

### Added
- Web portal & API server
- Webserver command
- Real-time database sync

## [6.0.0] - Previous Release

### Added
- Pure Python edition
- Enhanced auto-completion

### Removed
- Bash dependencies
- TUI interface (replaced with enhanced console)
