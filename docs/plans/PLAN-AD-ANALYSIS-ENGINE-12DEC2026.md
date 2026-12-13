# PLAN (initial) — robust Active Directory analysis engine (12DEC2026)

**Status:** INITIAL PLANNING — framing complete; **core architecture decisions signed off by
owner 12DEC2026** (see Key design decisions). Not yet Phase-4 researched / Phase-5 per-sprint
designed, not yet peer-reviewed (Phase 5 gate), not yet built.

**Vision (owner, 12DEC2026):** make purplesploit the number-one tool for Active Directory
assessments — "everything from pretty visuals and reporting to rock-solid automation and
state-of-the-art technical methods." This plan is the AD analysis engine that anchors that:
ingest the common AD-collection outputs, reason over them with context, visualize attack paths,
and turn recommended paths into executable, editable playbooks.

## Scope (the owner's four asks)
0. **Ingest** BloodHound, `ldapdomaindump`, `bloodyAD`, **and aranum** outputs. *(Owner,
   12DEC2026: use all four; adding tooling is authorized where it closes a gap.)*
1. **Smart context-driven analysis** of those outputs.
2. **Attack-path visualization dashboard page** — identify *any* valid BloodHound edge that
   escalates from an owned principal (or one we hold creds for) to another user/service, and
   render the candidate paths as a graph.
3. **AD playbook creation / editor / tasker dashboard page** — execute recommended playbooks,
   create new ones, and edit the recommended ones.

## Phase 0 — what already exists (build on this, do not rebuild)
| Capability | Module | Reuse for |
|---|---|---|
| Live DC-only BloodHound collection → identity graph | `validation/bloodhound_collect.py` | ingestion (live source) |
| BloodHound ACL → bound, probe-checked actionable hops (WRITE-DACL, GENERIC-ALL, SHADOW-CREDS, FORCE-CHANGE-PASSWORD, TARGETED-KERBEROAST, group writes) | `validation/bloodhound_candidates.py` | analysis (edge→technique mapping) |
| Rank credential-producing hops toward DA | `validation/bloodhound_rank.py` | analysis (path scoring) |
| **Capability-state graph search to DA** (edges carry `pre`/`eff`, search not script, provenance-tagged, refuses DA seed) | `validation/engine/chain_engine.py` | **the path engine core** |
| Fenced dry-run planner + gated execution loop | `validation/autopwn.py` | tasker execution + path projection |
| Static operator command-book generator | `validation/playbook.py` | seed for editable playbooks |
| 568 capabilities + `ExecutionBroker` job API (`/jobs/run`, approve, stream) | `registry/`, `services/broker.py`, `services/registry_api.py` | tasker execution substrate |
| `bloodyAD` executor backend | `validation/executors/bloodyad.py` | ingestion (bloodyAD) + edge execution |
| Web dashboard (Alpine + vanilla JS + SVG) | `web/static`, `web/templates` | host the two new pages |

**Gap summary:** the engine core (chain_engine), BloodHound ingestion, and execution all exist.
NEW work is: (a) unify ingestion across the 3 sources into one AD graph model; (b) generalize
analysis from the registered-technique edge set to *any* BloodHound edge; (c) a graph-viz
dashboard page; (d) an interactive playbook editor/tasker page. `networkx`/`neo4j` are **not**
currently installed.

## Target architecture (building on the above)
```
  sources ─────────► ingest ──► AD GRAPH MODEL ──► analysis ──► paths ──┬─► viz page (graph)
  BloodHound (JSON)    (normalize   (nodes: principals,   (edge-aware    │
  ldapdomaindump        to one       computers, groups;    reachability  └─► playbook tasker
  bloodyAD              schema +      edges: ACLs, memberships, from owned    (recommend → edit →
  aranum (net-enum)     host/svc      sessions, deleg, ADCS;  set; technique-   execute via broker)
  (+ live collect)      overlay)      host/service overlay)   backed edges ranked)
```
- **One normalized AD graph model** (principals/computers/groups + typed edges) populated by a
  per-source adapter. BloodHound JSON is the richest identity/ACL layer; `ldapdomaindump` and
  `bloodyAD` fill/own LDAP object + ACL detail; **aranum network-enum supplies the host/service
  overlay** (which hosts run SMB with signing off, WebDAV/HTTP enrollment (ESC8), MSSQL, LDAP(S),
  coercion-reachable services) that turns a raw ACL edge into an *actionable, reachable* edge.
  Live `bloodhound_collect` remains a source. **New tooling is authorized** where a source leaves
  a gap (e.g. a dedicated SharpHound-CE/`nxc`-based collector, or an ADCS/relay-surface enricher).
- **Analysis** = `chain_engine`'s pre/eff search generalized to the full edge set: mark edges
  "actionable" when a registered technique can traverse them (reuse `bloodhound_candidates`'
  right→technique map), compute reachability from the owned/cred-held set to any
  user/computer/service, rank by cost/noise/recipe-verified.
- **Viz page** renders the graph + highlights computed paths; nodes owned/goal/intermediate
  styled; clicking a path hands it to the tasker.
- **Tasker page** turns a path into a recommended playbook (ordered registry-capability steps
  with edge-conditions), editable, executed through the existing `ExecutionBroker` job API
  (gated, fenced, audited) — the same backend the CLI/TUI use (preserves cross-surface parity).

## Key design decisions (DECIDED — owner 12DEC2026)
**D1 — BloodHound compatibility → CE + legacy (version-detected).** Ingest SharpHound JSON with
schema auto-detection; primary-target BloodHound CE (current standard), legacy-tolerant. Widest
compatibility. *(Alt not taken: CE-only / legacy-only — rejected to avoid breaking on the other
collector; revisit only if engagements standardize on one.)*

**D2 — Graph / path engine → in-process, extend `chain_engine`.** Pure-Python graph
(`networkx` or a light BFS/Dijkstra) extending the existing capability-state search. No external
service; offline/air-gap friendly; fits the single-tool ethos. *(Alt not taken: neo4j — rejected
for the external-service/ops burden and offline break; revisit only if graphs routinely exceed
~1M edges where Cypher's optimizer clearly wins.)*

**D3 — Visualization library → Cytoscape.js (recommended, not separately polled).** Purpose-built
graph viz with path highlighting and large-graph layouts, vendored for offline use, fitting the
existing Alpine/vanilla-JS page pattern. *(Alts: sigma.js (WebGL, huge graphs), d3-force (max
control, most work) — open to change during S3 if scale demands.)*

**D4 — Playbook model & execution → extend registry + broker + chain.** A playbook = a
declarative DAG of registry-capability steps with edge-conditions, stored as JSON, executed via
the existing `ExecutionBroker` job API, recommended by the path analyzer, seeded from
`playbook.py`. One execution backend keeps web/CLI/TUI parity and reuses the
destructive-gate/fence/audit guarantees. *(Alt not taken: a new standalone playbook engine —
rejected as a second execution path to secure and keep in parity.)*

**Sequencing → ingestion + analysis first** (S1 then S2), so the viz/tasker pages render real
data from the start. *(Alt not taken: thin vertical slice first — fine for an early demo, but
foundations-first was chosen.)*

## Proposed sprint map (each shippable, testable, revertable)
- **S1 — Unified AD graph model + ingestion adapters** (BloodHound CE/legacy JSON,
  ldapdomaindump, bloodyAD dump, aranum network-enum findings as the host/service overlay; live
  collector adapts in). Offline parsers, golden-file tests. Add a collector tool only if a needed
  attribute is unavailable from these four.
- **S2 — Generalized path analysis** over the full edge set (owned→target reachability,
  technique-backed edge marking, ranking). Extends `chain_engine`/`bloodhound_rank`.
- **S3 — Attack-path viz dashboard page** (Cytoscape.js, path highlight, owned/goal styling),
  served from the registry/analysis API; read-only.
- **S4 — Playbook schema + recommender** (path → recommended playbook JSON; seed from
  `playbook.py`).
- **S5 — Playbook editor/tasker dashboard page** (create/edit/recommend; execute via broker job
  API with the existing gates); cross-surface (CLI/TUI get the same playbook run verb).
- **S6 — Reporting polish** (path/finding narratives into the existing report generator).

## Risks & integrity guards
- **Authorization/safety:** execution stays behind the existing broker destructive-gate, fence,
  and acceptance gates — the tasker must not bypass them. Dry-run/plan is the default; execute is
  separately gated (mirror `autopwn`).
- **Secret-safety:** ingested dumps and the graph are operator data; keep collector secrets
  runtime-only (as `bloodhound_collect` already does); never persist creds into graph artifacts.
- **Offline/air-gap:** vendor the JS graph lib; no neo4j/network dependency at runtime.
- **Parity:** the tasker's execution path is the shared broker, so a playbook runs identically
  from web/CLI/TUI (consistent with the current 568-capability registry parity).
- **Measurement honesty:** "escalation edge" claims validated by the existing probe/proof
  receipts, not graph inference alone (`bloodhound_rank`'s existing advisory-only discipline).

## Open questions for the owner
Core forks resolved (D1/D2/D4 + sequencing, 12DEC2026). Remaining, to settle during S1/S3 design:
- Exact `ldapdomaindump`/`bloodyAD` output shapes to pin golden-file fixtures against.
- Whether to add a first-party SharpHound-CE/`nxc`-based collector (authorized) or rely on
  operator-supplied collector output for the offline-ingest path.
- Cytoscape layout/scale tuning (D3) once real graph sizes are known.

## Next steps (not yet done — this is the Phase 0–3 skeleton)
1. **Phase 4 (research):** pin the exact JSON/dump schemas for all four sources
   (BloodHound CE+legacy, ldapdomaindump, bloodyAD, aranum net-enum) with real sample fixtures;
   confirm `networkx` vs light-custom for the path layer; survey Cytoscape offline-vendor size.
2. **Phase 5 (per-sprint design):** fill S1/S2 with files-touched, the normalized graph schema,
   the edge→technique map (extending `bloodhound_candidates`), test plan + baselines.
3. **Phase 5 gate:** independent cross-family peer review of the plan before any build.
4. **Build S1** (unified graph model + 4-source ingestion), then S2.
