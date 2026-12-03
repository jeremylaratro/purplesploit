# PLAN — One unified purplesploit (3 commands, shared registry, aranum vendored) — 02DEC2026

**Owner directives (02DEC2026):** (1) one unified purplesploit, aranum functionality
**vendored under purplesploit via adapter shims**; (2) exactly three commands —
`purplesploit-cli`, `purplesploit-tui`, `purplesploit-web`; (3) web **and** TUI expose
**all** modules (validate/discover/run/…) and can pull parameters + creds uniformly, "just
like the rest." Cutover = **3 primary commands + the old 5 kept as deprecated forwarding
aliases for one release**, removed next minor.

**Path:** full cycle, Tier-1 architecture. Peer-reviewed before execution. **Release:**
major — **v8.0.0** (entrypoint/packaging contract change).

---

## Phase 0 — Frame (current state, measured)

- 8 `[project.scripts]` entrypoints (`python/pyproject.toml:59-67`): `purplesploit`
  (dual: validation OR console, `entrypoint.py`), `purplesploit-api`
  (`services/server.py` — "supported", but **broken**: no argparse, `--help` crashes,
  doesn't mount validation — Q/H1), `purplesploit-legacy-api` (`api/server.py` — the
  portal that *does* serve validation, "never expose remotely" per docs),
  `purplesploit-web` (`web/dashboard.py`), `purplesploit-report`, `purplesploit-validate`
  (`validation/cli.py`), `purplesploit-playbook`, `purplesploit-validate-web`
  (`services/validation_api.py`).
- **Two parallel worlds, no shared registry:** the *module framework* (`modules/{ad,ai,c2,
  crack,deploy,impacket,network,osint,recon,smb,utility,web}/` + `ui/` TUI (`commands.py`
  ~5957 lines) + `api/`/`web/` portals) and the *validation engine* (`validation/` +
  `validation/cli.py` + `services/validation_api.py`). Each surface hand-wires its own
  subset of capabilities → the dashboard/TUI/CLI diverge (the root cause behind the owner's
  "make them all the same" ask).
- aranum (`/srv/share/dev/aranum`, owner's repo, CC BY-NC-SA): network-enum orchestrator
  (`aranumtoolkit/network/`), privesc-enum standalones (`standalones/{linux,windows}`),
  service dispatchers. Only `aranum run -i <nmap>` is shimmed today (via `orchestrator.py`).
- Governing `CLAUDE.md`: author `jeremylaratro`, **no Claude attribution** (3 enforced hook
  layers, never `--no-verify`). Local-only tests (no CI). Base = `main` after #334 merges.

## Phase 1 — Objective & acceptance criteria

**Owner GOAL (02DEC2026), governing this effort:**
> 1. A fully updated, modern, **bug-free** purplesploit — no broken commands, all new
>    commands fully integrated.
> 2. Fully cohesive — **`purplesploit-web`, `purplesploit-tui`, `purplesploit-cli` are the
>    only 3 commands**.
> 3. Fully **synchronized tool-set** — every tool in CLI is in TUI is in web and vice versa;
>    all use **one routing engine**; all update simultaneously; all share the same sources.
> 4. A **world-class search + recursive checking engine**: audit **100+ hosts in a VLAN at
>    the individual local-privesc level**, parse the data, surface the right signals
>    **without drowning the operator in noise**.
> 5. A **world-class secrets scanner** for **mounted shares AND via ssh/winrm**.

Acceptance criteria:
1. `pip install` exposes exactly **3 primary commands** (+ 5 deprecated aliases that warn
   and forward for one release). (Goal 2)
2. A **single capability registry / routing engine** is the one source of truth; every
   capability (module-framework module, IOC25 technique, vendored-aranum capability)
   registers once with a uniform descriptor (name, category, param-specs, cred-requirements,
   run-fn, metadata). (Goal 3)
3. `purplesploit-cli`, `purplesploit-tui`, `purplesploit-web` each enumerate and drive the
   **same** registry — any capability listable, its params/creds settable, runnable from all
   three, no per-surface hand-wiring; adding a capability makes it appear in all three. No
   broken commands on any surface. (Goals 1, 3)
4. aranum's enum/privesc/dispatch capabilities are vendored under `purplesploit/` behind
   adapters as first-class registry capabilities (subsumes the standalone LOCAL-PRIVESC plan).
5. **Fleet privesc-audit engine** (Goal 4): enumerate local-privesc vectors across 100+
   hosts concurrently over ssh/winrm, normalize + aggregate cross-host, and present a
   signal-ranked, de-noised operator view (not 100× raw dumps).
6. **Unified secrets scanner** (Goal 5): one capability spanning mounted-share crawl +
   ssh + winrm with shared detection rules, proof.v1 secret-free receipts (reveals private).
7. No regression: full `tests/unit/` (baseline after #334) stays green; all 3 surfaces work
   live against GOAD.

## Phase 2 — Triage / guiding constraints

- **Correctness/parity items are P0** (the registry + surface parity — the owner's core
  ask). Entrypoint consolidation P0. aranum vendoring P1 (large, can follow the registry).
  Q's bug backlog folds in per-surface (H2/L11-L14 → CLI; M1 render → CORE; M1-JS/M2/M3/M4/
  L16 → WEB; L1-L10 → TUI).
- **Out of scope (declared; repeat to every stream):** no new offensive *exploitation*
  capabilities (enum/identify only, per the earlier LOCAL-PRIVESC ruling); tool-hardening/
  compliance findings are not bugs; the escalate+pivot loop stays an ADR (ADR-004), not code;
  the NFS #66291 classification beyond the sudo case; changing proof.v1 scoring semantics.
- **Hazard (memory):** *vendoring has broken the test harness via static paths before.* The
  aranum vendor MUST preserve import paths/data-file resolution and keep a re-sync note; test
  immediately after vendoring.

## Phase 3 — Sprint map (sequenced; CORE foundation lands before surface parity)

- **S0 (prereq):** merge the hardened #334 (mount usability) — already in flight. Base.
- **S1 — Capability registry (CORE, foundation).** Define the registry + uniform capability
  descriptor; ADAPT the existing validation executors and module-framework modules to
  register in it (adapters, not rewrites). No surface changes yet. Exit: registry enumerates
  both worlds' capabilities with param-specs + cred-requirements; unit-tested.
- **S2 — Entrypoint consolidation (CORE).** Create `purplesploit-cli` (unified subcommands:
  the module-framework commands + validation + report + playbook, driven by the registry),
  `purplesploit-tui` (= the console, renamed from `purplesploit`), `purplesploit-web`
  (single portal). Keep old 5 as deprecated forwarding aliases (warn+forward). Update
  `pyproject.toml` scripts, DEPLOYMENT.md, CHANGELOG (Q/L15). Exit: 3 commands work; aliases
  warn+forward; tests green.
- **S3 — Web parity (WEB).** One `purplesploit-web` portal that renders every registry
  capability as a param/cred-driven form (generalizes the param-driven work Stream D started),
  fixes Q/H1 (supported+exposable), Q M1-JS/M2/M3/M4 + L16. Exit: all modules settable/runnable
  in the browser; live-verified; tests green.
- **S4 — TUI parity (CORE/TUI).** The console drives the registry so every capability is
  usable with the same param/cred pull; fix Q L1-L10. Exit: TUI parity with CLI/web; tests green.
- **S5 — aranum vendoring (CORE).** Vendor aranum's network-enum orchestrator, privesc-enum
  standalones, and dispatchers under `purplesploit/vendor/aranum/` (or `purplesploit/aranum/`)
  behind adapters that register as capabilities; preserve path/data resolution; keep a SYNC
  note (upstream commit pinned). Subsumes LOCAL-PRIVESC (enum) with the round-1 review
  findings (#1 terminal-kind, #2 read-only subset, #3 nonce-framing, #4 secret-scrub, #5
  remote bounds, #6 root resolution, #9 eff/probe). Exit: aranum capabilities appear in all 3
  surfaces; tests green.
- **S7 — Fleet privesc-audit engine (Goal 4; CORE, builds on S5).** A `FLEET-PRIVESC`
  capability: take a host scope (CIDR/VLAN/host-list, 100+), fan out the read-only privesc-
  enum (S5) concurrently (bounded worker pool + per-host deadline + global budget), normalize
  each host's vectors, then a **cross-host aggregator** that dedupes, clusters by vector
  class, ranks by exploitability/severity, and emits a **signal-ranked, de-noised** summary
  (top vectors + affected-host counts) plus a drill-down — never 100× raw dumps. Exit:
  audits a 100+ host scope within budget; operator view shows ranked signals; unit-tested on
  synthetic multi-host fixtures.
- **S8 — Unified secrets scanner (Goal 5; CORE, builds on S5 + existing loot).** One
  `SECRETS-SCAN` capability over three transports — mounted-share crawl (reuse SHARE-LOOT
  `_ContainedDir`/`LocalMountReader`), **ssh** (new, `nxc ssh`), **winrm** (generalize
  `onhost_search`) — all feeding ONE shared detection-rule engine (extend `loot_rules`:
  keys, GPP cpassword, tokens, cloud creds, .env/config, browser/thickclient stores),
  bounded, with proof.v1 secret-free receipts (matches go to `_reveal`, never the receipt).
  Exit: scans all three transports against GOAD with shared rules; low false-positive;
  receipts clean; unit-tested.
- **S6 — ADR-004 (design only):** escalate+pivot loop. No code.
- **Release v8.0.0** after S1–S5, S7, S8 land + ADR: version bump, full gate, tag, build,
  GH release.

**Parallelism:** S1 is the gate for S3/S4 (both consume the registry). S1→S2 are CORE and
sequential. Once S1 lands, S3 (WEB) and S4 (TUI) run in parallel (disjoint surfaces); S5
(CORE) runs alongside. QA (Stream Q) sweeps each surface as it lands and reports to me.

## Phase 4/5 — Key designs (open decisions weighed)

### Capability registry (S1) — the heart
A `Capability` descriptor: `id`, `name`, `category`, `surface_kind` (module|technique|
aranum), `param_specs: list[ParamSpec]` (reuse validation's `ParamSpec` shape so param
pulling is uniform), `cred_requirements`, `run(ctx, params) -> result`, `metadata`
(mutating/destructive/read-only, description, help). A `CapabilityRegistry` collects them at
import via a decorator/registration call.

- **D1 — adapt vs rewrite (chosen: ADAPT).** Wrap existing validation executors and module-
  framework modules in thin registry adapters; do NOT rewrite their logic. Alternative (one
  new canonical capability class everything is ported to): rejected for this effort — too
  large, too risky; adapters give parity now, canonicalization can follow. Flip: if adapters
  prove too leaky.
- **D2 — one registry, two capability families.** module-framework modules and validation
  techniques keep their native execution paths behind the adapter; the registry unifies
  *discovery + param/cred description + invocation entry*, not their internals.

### aranum vendoring (S5) — owner decision: vendor via adapters
Copy aranum's `aranumtoolkit/network/`, `standalones/{linux,windows}`, and dispatchers under
`purplesploit/`; wrap with adapters registering as capabilities. Preserve relative path/data
resolution (the known vendoring hazard). Record upstream commit + a `VENDOR-SYNC.md`.
Shell/transport for the privesc-enum capability follows the round-1 review findings
(nonce-framed records, read-only script subset, remote bounds, secret-scrub, no raw evidence
in receipts). LOCAL-PRIVESC's terminal-kind blocker (#1) resolved here: the scorer contract
is `ad-lab-harness/adlab/proof_adapters.py` + `score_proof.py` (located in-tree) → add the
new terminal kind to BOTH purplesploit `proof.py` and `adlab` (they must mirror).

### Entrypoint consolidation (S2)
`[project.scripts]`: `purplesploit-cli=purplesploit.cli:main`,
`purplesploit-tui=purplesploit.tui:main` (= current console `main`),
`purplesploit-web=purplesploit.web_portal:main` (the unified portal). The old 5 map to tiny
`*_deprecated_alias` mains that print a stderr deprecation note naming the replacement and
forward argv. `purplesploit-cli` dispatches subcommands from the registry + keeps
`validate/discover/run/...` working.

## Phase 6–8 — execution via streams (orchestrated)

- **CORE (Stream T)**: S1, S2, S4, S5 (+ CLI bug fixes H2, L11-L14, M1-render). Foundation
  first (S1→S2), then S4/S5.
- **WEB (Stream D)**: S3 (+ web bugs). Starts once S1 registry API is available.
- **QA (Stream Q)**: sweeps each surface as it lands; reports to orchestrator.
- **Orchestrator (me)**: resolve cross-stream contracts (registry descriptor shape, the
  adlab terminal-kind), independent diff review per sprint, own all merges + the single
  v8.0.0 release (verify `origin/main` advanced before any branch delete), write ADR-004.

Each stream: own branch/worktree, disjoint files, conventional commits, no attribution, full
`tests/unit/` gate read from raw output, draft PR, report to orchestrator, no merge/version-
bump/release.

---

## Addendum — owner adds (02DEC2026, second batch)

| Item | Requirement | Maps to | Notes |
|------|-------------|---------|-------|
| A | **Auto-enumeration rock solid** | S5 + Goal-1 hardening | The aranum `auto-enum.sh` / `aranum run` path (network enum → discover) must be robust: bounded, fail-closed, no crashes on partial/absent output, deterministic. Dedicated robustness pass + tests in S5. |
| B | **Web completion — every command on the web** | S3 (expanded) | A web **console** (interactive command surface), a web **dispatcher** (routes any registry capability), **creds** mgmt, and every CLI/TUI command present on the web. Full parity is registry-driven (needs S1); the console/dispatcher shell is S3. |
| C | **Web insecure by default, no API token by default** | S2/S3 | `purplesploit-web` defaults to **insecure (no token)**; opt-in `--secure`/token to require auth. Resolves Q/M3 (techniques not loading without token) for free. |
| D | **Fix "invalid origin" dashboard error** | S3 (do NOW, pre-S1) | Cause: `services/security.py:235-237` rejects any `Origin` not in `allowed_origins`, whose default is port-less `http://localhost,http://127.0.0.1`; real access is `http://host:PORT`/LAN IP → 403. Fix: in insecure mode skip the origin/CSRF guard; in secure mode derive allowed origins from the bind host:port and match host regardless of port. |
| E | **Crawl MULTIPLE mounted shares** | Sprint 2 (#334, same round) | Make `--share-local-path` **repeatable** (accept N mountpoints); each path independently gets the HIGH-3 containment hardening (component-wise no-symlink, mnt-id+fstype pin). Folded into Stream T's active #334 round so every path is hardened once. |
| F | **Discover = hybrid native + `--aranum` full recursive enum** | S5 + Goal-4 | `discover` gains a hybrid mode running BOTH purplesploit's native enumeration AND aranum's full recursive enum (`aranum run` recursive), merging + de-duping findings into one ranked view. `--aranum` flag (and/or default hybrid). Built on the vendored aranum (S5) and feeds the fleet engine (S7). |

**Dispatch now (pre-S1, independent of the registry):** Stream D (WEB) does D + C + Q's
web bugs (M2/M3/M4/L16) on its own branch. Item E → Stream T's current #334 round. Items
A, B, F stay sequenced after S1/S5 as noted.

---

## REVIEW ROUND 1 (architecture, Daybreak Blue xhigh) — ALL ACCEPTED; plan revised

Goal feasible, but the naive design was not execution-ready. Binding revisions:

### Registry redesign (was BLOCKER-1) — NOT a `run_fn`; a 3-stage lifecycle
The registry stores **providers/factories**, not import-time run-fns. Each capability exposes:
- **`describe()`** → canonical param schema (a **superset** vocabulary: str/int/bool/path/
  url/ip/port/list + validation's kinds — reconcile `core/parameters.py` ⟷ validation
  `ParamSpec`) + cred-requirements + execution-mode (`sync|background|interactive_tty`) +
  public metadata.
- **`prepare(runtime, target_or_finding, credential_ref, inputs)`** → binds a live
  `Framework` (module world) or builds `ExecutorContext`+finding (validation world); validates
  inputs. (Validation params can't be described without ctx+finding — handled here.)
- **`submit()`** → returns a **job/result envelope** (typed PUBLIC result ONLY; private
  capabilities/reveals/teardown NEVER cratessable — see proof boundary below).
- **discover / autopwn / report / playbook stay ORCHESTRATION commands OVER the registry**,
  not ordinary capabilities.

### Proof/gate boundary (was HIGH-5) — enforceable, not intent
- Executor adapters MUST call `ValidationExecutor.run`/`run_composable` (which build+scrub
  `proof.v1`) — **NEVER `execute()` directly, never serialize its raw artifact.** (Corrects
  the staged S1 brief.) Direct run-fns are inaccessible to surfaces.
- Module executions return **module results**, NOT fabricated `proof.v1` receipts.
- Required parity tests across CLI/TUI/web: gate-denial, destructive-approval, rollback-
  failure, and a **sentinel secret proven absent** from HTTP/SSE, terminal, logs, jobs, receipts.

### Web backbone (was BLOCKER-2) — pick the composition root FIRST
- **New sprint S2a (web backbone), BEFORE repointing `purplesploit-web`:** composition root =
  `services.server.build_application`; mount the validation router + UI under its
  `ApplicationSecurity`; add **one execution broker** that applies engagement policy + the
  validation authorizer/destructive gates + the shared credential resolver + job protocol.
  Do NOT import `api.server.app` into the new portal. (Stream D's current origin/insecure fix
  lands in the shared `services/security.py`, so it ports onto this root.)

### Execution-mode normalization (was HIGH-1) — new sprint S2b
- Inventory EVERY module operation's mode; several call `input()` (`modules/network/
  nxc_smb.py:197`) or need interactive stdin (`modules/impacket/wmiexec.py:87`). Broker models
  `sync|background|interactive_tty`; for web/TUI parity, interactive_tty ops get **non-
  interactive configured equivalents** (params), not just hidden.

### Entrypoint table (was HIGH-2) — 8 names, explicit (NOT "old 5")
| Current | Fate | Translation |
|---------|------|-------------|
| `purplesploit-web` | **PRIMARY (keep)** | — |
| `purplesploit-cli` | **PRIMARY (new)** | registry-driven subcommands |
| `purplesploit-tui` | **PRIMARY (new)** | = console `main` |
| `purplesploit` (dual) | deprecate+warn | bare→`purplesploit-tui`; `validate …`→`purplesploit-cli …` |
| `purplesploit-validate` | deprecate+warn | → `purplesploit-cli` (validate subcmds become cli subcmds) |
| `purplesploit-report` | deprecate+warn | → `purplesploit-cli report …` (prepend `report`) |
| `purplesploit-playbook` | deprecate+warn | → `purplesploit-cli playbook …` (prepend `playbook`) |
| `purplesploit-api` | deprecate+warn | → `purplesploit-web` |
| `purplesploit-legacy-api` | deprecate+warn | → `purplesploit-web` |
| `purplesploit-validate-web` | deprecate+warn | → `purplesploit-web` |
Avoid import cycles via an explicit composition-root factory (no import-time global wiring).

### aranum vendoring (was HIGH-3 + MED) — wheel-safe + license
- Define an **exact vendor-root layout** under `purplesploit/`; a **dependency-closure
  manifest** per enabled read-only capability (some network paths pull `standalones/creds`,
  `standalones/jabber`; aranum resolves roots via `__file__`/`parents[2]` — `manifest.py:81`);
  **recursive package-data** rules in `pyproject.toml` (today only enumerated patterns —
  `:81`); resource-root resolution through a **single adapter**. **Gate S5 on build+install
  tests from BOTH wheel and sdist, run from an unrelated CWD**, verifying every registered
  dispatcher's required files exist.
- License: both are CC BY-NC-SA 4.0 (compatible); retain an aranum license/NOTICE, link, and
  identify modifications; `VENDOR-SYNC.md` = upstream name/URL/commit + change history.

### Terminal-kind / scorer (was HIGH-4) — truth entry required, not just allowlists
- Add `privesc_vectors_enumerated` to BOTH `proof.py:40` and `adlab.proof_adapters.py:23`
  allowlists — **AND** add a reviewed `LOCAL-PRIVESC` **truth entry** in the harness
  (`score_proof.py:76` keys on the proof-truth entry: terminal, class, mutation status,
  vulnerable identities, anchor), else scoring = `technique_not_in_truth`. Do NOT add this
  read-only kind to `MUTATING_TERMINAL_KINDS`. Add **cross-repo contract tests** comparing the
  two allowlists + scoring a pos/neg fixture. (Pre-existing drift noted: purplesploit has
  `relay_exposure`, the adlab adapter lacks it — flag as its own item, not adopted here.)

### Sprint map — REVISED
- S0 merge hardened #334 (+ item E multi-share) → base.
- **S1 registry** = the describe/prepare/submit lifecycle + canonical schema + job/result
  envelope + public/private boundary, adapters for both worlds (executor adapter calls
  `run`/`run_composable`), **plus a VERTICAL SLICE** (one module op + one validation technique
  driven through CLI+TUI+web) and **one vendored-aranum provider spike** — before the API is
  frozen.
- **S2a web backbone** (composition root + execution broker + cred resolver + job protocol) →
  then **S2b execution-mode normalization** (sync/bg/interactive_tty + non-interactive variants).
- **S2c entrypoint consolidation** (8→3 + deprecations per table).
- S3 web parity (console/dispatcher/creds/all commands + items C/D + Q web bugs) and S4 TUI
  parity run in parallel **only after** S1+S2a land (shared cred resolver/job protocol/gates/
  result-boundary are prerequisites — S3/S4 are NOT disjoint before that).
- S5 aranum vendoring (wheel-safe, per above) + Item F hybrid discover + Item A auto-enum
  robustness. S7 fleet privesc-audit. S8 unified secrets scanner. S6 ADR-004 (design only).
- Release v8.0.0 after S1–S5, S7, S8 + ADR.

---

## REVIEW ROUND 2 (foundation verification) — composition root / proof boundary / terminal-kind CONFIRMED correct; 3 lifecycle fixes folded

Confirmed sound: `run`/`run_composable` share the receipt builder and `ComposableResult`
splits public receipt from private capabilities/teardown (broker extracts ONLY `receipt`,
never serializes `ComposableResult`); `services.server.build_application` IS the right
composition root (routers inherit `ApplicationSecurity`; don't touch legacy `api.server.app`);
terminal-kind needs a proof-truth entry + must NOT enter `MUTATING_TERMINAL_KINDS`.

Three binding lifecycle fixes (into S1):

1. **(was BLOCKER) Circular param discovery → add `PreparedCapability`.** Lifecycle is:
   `describe()` (static/coarse schema + metadata, no runtime) → **`prepare(runtime,
   target_or_finding, credential_ref)` → returns a `PreparedCapability` exposing its BOUND
   schema + defaults** (validation needs ctx+finding before params are knowable — `base.py:731`;
   modules materialize options/DB-defaults/operations only after construction with a live
   Framework — `module.py:201`) → **`submit(inputs)`** validates against the bound schema +
   executes. Surfaces call describe→prepare→(render bound schema)→submit.

2. **(HIGH) Native-module public/private projection.** `BaseModule.run()` returns an
   arbitrary dict and external modules return raw stdout/stderr (`module.py:352,703`);
   `framework.py`'s redactor only knows sensitive field NAMES + known input values
   (`:756`), so a NEW secret in ordinary stdout stays public. FIX: the module adapter emits a
   **typed public module-result projection**; raw streams/artifacts stay private or by-reference;
   the cross-surface parity tests include a **module fixture that prints a sentinel secret to
   stdout** and assert it is absent from the public result/HTTP/SSE/logs.

3. **(HIGH) Per-invocation session isolation.** `Framework` owns one mutable `Session`
   (`framework.py:61`); modules read its selected target/credential and every run auto-populates
   from that shared state (`:648`, `module.py:390`). FIX: `prepare()` yields a **per-invocation
   session/runtime VIEW** (or binds+locks every context-derived field WITHOUT mutating the
   global selection). **S1 freeze-gate adds: two CONCURRENT module runs with distinct
   target/credential refs must not cross-contaminate.**

**Foundation design is now settled** — the S1 vertical slice (one module op + one technique
through CLI+TUI+web, + a vendored-aranum spike, + the sentinel-secret and concurrent-isolation
tests) is the empirical gate that proves the lifecycle in code. No round-3 paper review;
the slice is the proof.
