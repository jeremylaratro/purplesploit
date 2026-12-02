# PLAN — Validation web service (port the full portal onto the new commands)

**Status:** S1 (API) + S3 (dashboard UI) landed on main 01DEC2026; S2 (async jobs, gate approval, authenticated reveal) pending.
**Repo:** purplesploit · **Base SHA:** main `515aa51` (v7.0.2) · **Date:** 01DEC2026
**Methodology:** full cycle (cross-module, new HTTP contract, interactive UI) — Tier 2.

---

## Phase 0 — Frame

- Project: `/srv/share/dev/purplesploit` (git). Governing `CLAUDE.md`: no Claude attribution
  in commits/PRs; author = `jeremylaratro`; hook-enforced; tests are the merge gate (no CI
  runner); durable docs in `docs/` dated.
- Base: main `515aa51` (7.0.2). The validation engine (`purplesploit/validation/`) is reachable
  today **only** via the CLI (`purplesploit-validate`, `purplesploit-playbook`). The three
  existing FastAPI surfaces (`web/dashboard`, `services /api/v1`, legacy `api/server` portal)
  are all wired to the OLD module framework and expose **0%** of the validation engine
  (surveyed 01DEC2026).

## Objective & acceptance criteria

**Objective:** an operator can drive the full IOC25 validation workflow from a web UI —
discover pathways, run/validate any of the 25 top techniques (and the broader 64), manage the
credential store, read live job output, and retrieve recovered secrets — with the same honesty
and authorization guarantees as the CLI.

**Acceptance criteria:**
1. Every validation CLI command (`ioc`, `discover` [+`--proposals`], `run <TECH>`, `autopwn`,
   `pipeline`, `chain`, `creds list/add/select/export`, technique registry) has an HTTP endpoint
   that produces the same receipt/result the CLI does.
2. Long-running technique runs execute as async jobs with live streaming (SSE/WebSocket) and a
   final proof.v1 receipt.
3. Destructive/mutating techniques surface the authorization-gate approval in the UI before the
   mutation fires (parity with the CLI confirmer).
4. Recovered secrets are revealed only over an authenticated, localhost-bound endpoint via an
   explicit per-item action (decision D3); never returned in a normal result body.
5. A full interactive UI: dashboard, per-technique forms, discover→proposal→run flow, a live job
   viewer, a credential-store view, and a C2-style command terminal that runs validation commands.
6. No regression to the existing CLI, the module-framework surfaces, or the test suite.

## Locked decisions (operator, 01DEC2026)

- **D1 — Architecture = hybrid.** Build the new validation router on the `services` `/api/v1`
  backbone (token auth, SSE job streaming, health/ready, `build_application`), and recreate the
  original portal's UI + C2-style terminal on top, bound to the validation engine. Do **not**
  inherit the legacy module-framework coupling.
- **D2 — UI = full interactive.** Dashboard + forms for discover/run/autopwn/creds/ioc + live job
  streaming + a command terminal, first delivery.
- **D3 — Secrets = reveal on authenticated localhost.** Reveal a recovered secret over HTTP only
  on a localhost-bound server behind token auth, via an explicit per-item "reveal" action; normal
  result bodies stay masked. (Widens secret exposure vs. the tty-only CLI model — the reveal
  endpoint must be localhost-bound, token-gated, audit-logged, and off by default.)

## Phase 1 — Gap analysis (what must be built; all greenfield)

| ID | Gap | Evidence |
|----|-----|----------|
| G1 | No HTTP surface runs a validation technique | survey: 0 matches for `validation`/`run_technique` in `web,services,api` |
| G2 | No async job model for validation runs (CLI is synchronous) | `cli._run` executes inline; JobManager is wired to module `ExecutionRequest` only |
| G3 | No web authorization-gate approval path for destructive techniques | CLI uses a tty confirmer (`AutoConfirm`/prompt); no web equivalent |
| G4 | No HTTP secret-reveal (CLI reveals only on `/dev/tty`) | `reveal_sink.py` writes `/dev/tty`; `_prompt_secret` tty-gated |
| G5 | No web CredentialStore management | CredentialStore is CLI/library only |
| G6 | No UI bound to validation | `web/static` portal JS calls only `/api/c2/*`, module routes |
| G7 | No API tests / frontend scaffold for validation-over-HTTP | `tests/unit/validation/` has 0 TestClient/fastapi usage |
| G8 | No entry point to launch the validation web service | pyproject scripts are all module-framework surfaces |

## Phase 2 — Triage

| ID | Rel | Cx | Tier | Lane | Note |
|----|-----|----|----|------|------|
| G1 | 5 | 4 | now | S1 | core — the technique-run endpoint + registry/ioc/discover |
| G2 | 5 | 4 | now | S1/S2 | async job model for long runs + streaming |
| G3 | 5 | 4 | now | S2 | destructive-gate approval over HTTP (security-critical) |
| G4 | 5 | 3 | now | S2 | reveal endpoint (D3) — localhost+token+audit |
| G5 | 4 | 2 | now | S1 | creds CRUD endpoints |
| G6 | 4 | 4 | now | S3 | full UI (D2) |
| G7 | 5 | 2 | now | S1–S4 | API tests per sprint |
| G8 | 3 | 1 | now | S4 | entry point + packaging + docs |

Out of scope (declared): changing the validation engine's semantics; replacing the module-framework
surfaces (they stay); networked/non-localhost exposure; auth beyond the existing token model.

## Phase 3 — Sprint map

- **S1 — Validation API backbone (read + sync run).** New router mounted on the services app:
  `GET /api/v1/validation/techniques` (registry + param_specs), `GET …/ioc` (readiness),
  `POST …/discover` (+proposals), `POST …/run/{technique}` (synchronous for fast/read-only
  techniques), `GET/POST …/creds` (list/add/select/export, masked). Token-auth-protected. API
  tests via TestClient. **Exit:** a client can enumerate techniques, run IOC/discover, and a
  non-mutating technique end-to-end over HTTP, masked.
- **S2 — Async jobs, authorization gates, secret reveal.** Validation job adapter (submit a
  technique/autopwn run as an async job), SSE/WS streaming of step events, a web approval flow for
  the destructive-confirm gate, and the D3 authenticated localhost reveal endpoint (audit-logged).
  **Exit:** a mutating technique runs as a streamed job, pauses for approval, completes with a
  receipt; an operator reveals a recovered secret via the explicit endpoint.
- **S3 — Full interactive UI.** Recreate the portal: dashboard, per-technique forms (driven by
  `param_specs`), discover→proposal→run flow, live job viewer, creds view with reveal, and a
  C2-style command terminal that runs validation commands. Vanilla HTML/JS (match the original).
  **Exit:** the whole workflow is drivable from the browser.
- **S4 — Entry point, packaging, docs, hardening.** `purplesploit-validate-web` entry point
  (localhost-bound, token-gated), package-data for the new UI assets, operator doc, and a security
  pass (bind, auth, audit, no-secret-in-logs). **Exit:** `pip install` + one command launches it;
  docs complete; release.

Each sprint: own branch, API tests, independent diff review, Phase 7/8. Sprints are sequential
(S2 builds on S1's router; S3 on S2's job/stream/reveal APIs).

## Phase 4 — Research (TBD)

*Pending the interface-extraction pass: exact services backbone signatures (`build_application`,
router attach, token-auth dependency, SSE), JobManager API, validation programmatic entry points
(orchestrator run, discovery, autopwn, CredentialStore, reveal, registry, ValidationConfig).*

## Phase 5 — Per-sprint plan (TBD)

*Candidate methods per decision, test plan, baselines, rollback — filled after Phase 4, then
peer-reviewed (cyber-tier, independent) before S1 implementation.*

## Rollback

Each sprint is additive (new router/module/UI/entry point); nothing modifies the existing
surfaces or the engine. Rollback = revert the sprint's merge; the new entry point and router are
not wired into existing apps unless explicitly mounted.
