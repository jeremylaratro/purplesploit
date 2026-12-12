# ADR (11DEC2026) — Separation of concerns between aranum and purplesploit

**Status:** PROPOSED — analysis + recommendation only. Awaiting owner decision on
the boundary and an independent Tier-2 peer review (see *Review gate*) before any
implementation sprint. No code is changed by this ADR.

**Author surface:** architecture. **Scope:** the conceptual + mechanical boundary
between the two owner-authorized pentest tools `aranum`
(`/srv/share/dev/aranum`, v0.36.0) and `purplesploit`
(`/srv/share/dev/purplesploit`). **Supersedes nothing;** refines the integration
shipped under `docs/plans/PLAN-002-28OCT2026-aranum-purplesploit-integration.md`
and sits beneath the north-star in `docs/adr/ADR-003-27NOV2026-...md`.

---

## The owner's question (verbatim)

> "Consider the best way of separation between these two tools. Does aranum do
> enum, then purplesploit handles foothold+? Does purplesploit just wrap and
> automate all of aranum? Or something else?"

With the standing requirement that **all new aranum features be accessible via
purplesploit (feature parity)** and that the boundary make parity **maintainable
— not a perpetual catch-up.**

---

## Context — what each tool is and does today (with evidence)

### aranum: a self-describing, fast-growing enumeration/detection engine

aranum's own charter (`/srv/share/dev/aranum/CLAUDE.md:10-15`) lists three things:
privilege-escalation enumeration scripts, "network service enumeration dispatchers
driven from nmap output," and "targeted post-discovery exploitation helpers
(ActiveMQ, Redis, SMTP, GraphQL)." Its OPSEC invariants
(`CLAUDE.md:162-169`) pin the posture: **enumeration-only unless the operator
passes an explicit `--write`/`--exploit`/`--rce` flag**, no persistence, no
detection-evasion.

The shape in the tree is sharper than the charter:

- **The enumeration/detection lane is systematic, large, and machine-described.**
  There are **83 service dispatchers** (`enum-*.sh`) catalogued in two generated
  data files:
  - `aranumtoolkit/network/dispatchers.json` — one record per dispatcher
    (`name`, `script`, `alias_of`, `category`, `uses_credentials`, `tool_family`),
    **auto-generated from the `enum-*.sh` tree** by
    `aranumtoolkit/network/gen-dispatchers.py:61-80`. Its digest-pinned schema
    (`aranumtoolkit/schemas/dispatchers-1.schema.json:5`) states its purpose
    outright: *"Published list of network service-enumeration dispatchers
    (PLAN-002 A1.5), generated from the enum-*.sh tree. **Consumed by
    purplesploit's recon/aranum registry (AC-01).**"*
  - `aranumtoolkit/network/service-metadata.json` — 83 richer service rows
    (`schema_version`, `defaults`, `phase_catalog`, `services`), each with
    `dispatcher`, `phases`, `priority_base`, `risk`, `requires_opt_in`,
    `requires_auth`, `default_ports`, `tags`, `next_actions`. aranum's **own**
    planner consumes it (`aranumtoolkit/network/plan.py:29,583-586`), so the enum
    lane is already metadata-driven end to end *inside* aranum.
  - Risk posture across those 83 services: **77 `read-safe`, 5 `aggressive-gated`,
    1 `manual-only`; 6 require opt-in.** The dispatcher roster is overwhelmingly
    read-safe fingerprinting/enumeration — exploitation is **not** in it.
- **This lane grows weekly and keeps its manifest current.** PLAN-004
  (`docs/plans/PLAN-004-11DEC2026-dispatcher-coverage-expansion.md`) and PLAN-005
  (`docs/plans/PLAN-005-11DEC2026-tier1-enterprise-attack-surface.md`) are both
  dispatcher-expansion plans. v0.36.0 added six dispatchers; every such add
  "regenerates `dispatchers.json` via `gen-dispatchers.py`" and appends a
  `service-metadata.json` row (CHANGELOG `[v0.36.0]`). **Crucially, PLAN-005
  explicitly keeps exploitation out of the dispatcher lane:** its *Out of scope*
  section (PLAN-005:401-410) says exploitation helpers "are either out of this
  repo entirely or route through the existing lockout-aware scheduler — not
  PLAN-005." aranum's momentum is detect/identify.
- **The exploitation lane is small, heterogeneous, and NOT machine-described.**
  The "targeted exploitation helpers" are a handful of per-service standalone
  tools under `standalones/` (activemq, redis, graphql, jabber, tomcat, smtp, ot,
  …). They have **tool-specific, non-uniform verb vocabularies** and **no
  manifest**:
  - the GraphQL tool `standalones/graphql/gql.py:1189-1270` owns
    `introspect/ls/describe/call/loop/diff/raw/suggest/apq-probe/csrf-probe` —
    and these verbs **introspect/describe a *target* GraphQL endpoint**, they are
    *not* aranum describing its own capabilities;
  - `standalones/jabber/openfire-cve-2023-32315.py:565-579` and
    `standalones/tomcat/tomcat-war-deploy.sh` own `detect/exploit/cleanup`;
  - `aranumtoolkit/network/harvest.py:717` owns `promote`;
    `aranumtoolkit/network/manifest.py:294,311` owns `stage-begin/build`.

  There is **no catalog of these standalones** (`grep -c standalones`
  against `dispatchers.json` = 0). aranum cannot enumerate its own exploitation
  surface programmatically.

**Correction to a premise in the question.** The list
`detect/exploit/suggest/introspect/call/raw/csrf-probe/apq-probe/stage-begin/
stage-end/promote/diff/loop/build/ls/describe/cleanup` is **not** a set of
`aranum` CLI subcommands. The top-level `aranum.py` dispatch table
(`aranum.py:49-66`) is a different, smaller set — `plan, run, report, dashboard,
merge, iter, bulk-linux, bulk-windows, ssh-triage, ssh-key-triage, local, sweep,
export-recce` + local `queue/version/selftest/deps-check`. The verbs in the
question are **sub-subcommands of individual standalone exploit tools.** This
matters: "expose all ~15 of aranum's subcommands" conflates two very different
layers — the uniform, self-describing enum dispatcher layer, and the ad-hoc
per-tool exploit-verb layer. Only the first can be exposed by generation; the
second cannot, as things stand.

### purplesploit: a proof-generating VALIDATION + autopwn framework on one broker

purplesploit's thesis is **not** breadth. It is (1) **validation** — proving a
technique actually works with a **secret-free `proof.v1` receipt**, and (2)
**adaptive multi-hop autopwn** toward DA. The north-star
(`docs/adr/ADR-003-27NOV2026-...md:7-9`) is the owner's: *"I want everything we
find to be a producer … all usable whether manually operator directed, or
automated via scan/find/act … Eventually … all chainable."*

The structural achievement is a **unified capability registry + one execution
broker surfaced identically on web/CLI/TUI**:

- `registry/spec.py:135-166` — every capability is a `CapabilityProvider` with a
  `describe()→CapabilitySpec / prepare()→PreparedCapability / submit()→JobResult`
  lifecycle, tagged `surface_kind ∈ {module, technique, aranum}`, with a strict
  PUBLIC/PRIVATE split (secrets never serialize; `spec.py:199-243`).
- `services/broker.py:1-40,184,197` — the `ExecutionBroker` is the single
  enforcement point every surface drives: destructive-confirmation gate, validation
  authorizer gate, engagement-policy gate; `catalog(surface_kind)` lists the same
  IDs everywhere.
- `registry/loader.py:156-174` — `build_full_registry()` is the single source of
  truth every surface (web/CLI/TUI) must build through.

**The tell is in how the three worlds register** (`loader.py`):
- validation techniques register **dynamically** — `register_validation_executors`
  iterates the `EXECUTORS` dict (`loader.py:36-45`);
- framework modules register **dynamically** — `register_framework_modules`
  iterates `framework.modules` + their operation manifests (`loader.py:48-84`);
- **aranum registers as exactly three hard-coded providers** —
  `register_aranum` instantiates `AranumNetworkEnumProvider` +
  `AranumPrivescEnumProvider` (`loader.py:92-101`) and `register_fleet`
  instantiates `FleetPrivescProvider` (`loader.py:109-117`).

So purplesploit's *own* worlds grow parity for free; **aranum is the one world
wired by hand.**

### The current integration and its limits

aranum reaches purplesploit by **three mechanisms**:

1. **A frozen file-contract bundle** (PLAN-002). aranum emits a
   `bundle-manifest.json` + `findings-2` envelope; purplesploit imports, verifies
   digests, enriches from the KB, and derives analysis (reuse/effective-access,
   posture) — a producer/consumer contract, *not* a code merge
   (`PLAN-002:23-55`). All of P1–P6 merged (#115–#120).
2. **Three registry capabilities over a VENDORED copy** —
   `aranum/network-enum`, `aranum/privesc-enum` (`registry/adapters/aranum.py:604,
   748`), and `aranum/fleet-privesc` (`registry/adapters/fleet_privesc.py`). The
   adapter talks to aranum **only by subprocess, never by import**, and emits a
   coded public envelope (counts + a findings-path by reference), with the whole
   runner result held private.
3. **`discover --aranum`** — the validation `discover` command can run aranum's
   `auto-enum.sh` first pass + `iterative-enum.sh` recursively as a hybrid
   (`validation/cli.py:680,997`; `validation/aranum_enum.py`), gated on
   `--nmap`/`--findings-json`.

Its limits — all evidence-backed:

- **Version drift is real and already happening.** The vendored copy is **aranum
  0.34.0** (`vendor/aranum/VERSION`), a verbatim copy pinned to commit
  `19beab77…`, vendored 03DEC2026 (`vendor/aranum/VENDOR-SYNC.md:11-13`). Upstream
  is **0.36.0**. The vendored `dispatchers.json` lists **76 dispatchers**; current
  upstream lists **83**. That is **7 missing dispatchers + two minor versions of
  dispatcher fixes** the integration cannot see. Even aranum's *own* committed
  `dispatchers.json` shows the hazard: its `tool_version` reads `0.35.6` against a
  `VERSION` of `0.36.0`, i.e. a manifest can lag its tool by a patch.
- **Re-sync is a manual four-step ritual** (`VENDOR-SYNC.md:81-89`): re-copy trees,
  normalize perms, re-run the wheel-safety gate, **and re-audit the read-only
  privesc subset for write-ops if it changed.** Nothing fails the build when it is
  skipped — drift is silent.
- **Only a sliver of aranum is exposed.** Three capabilities stand in for 83
  dispatchers + the whole standalone exploit library. The exploit standalones that
  *are* vendored (e.g. the jabber Openfire CVE) are explicitly **"inert package
  data … no adapter runs them"** (`VENDOR-SYNC.md:76-78`); the other exploit trees
  (activemq/graphql/redis/smtp/tomcat/ot) and the top-level `aranum.py` CLI are
  **not vendored at all** (`VENDOR-SYNC.md:50-54`).
- **The privesc exposure is hand-curated and SHA-pinned.** The read-only subset is
  a hardcoded allowlist with per-file SHA-256 pins (`adapters/aranum.py:131-170`);
  any upstream edit forces a manual re-audit before it is trusted again. This is
  correct for safety but is the opposite of automatic.
- **Even the wired enum capability does not actually run on stock surfaces.**
  `aranum/network-enum` returns `status: running, ran: false` unless a surface
  injects a `Runtime.aranum_runner`, which **no stock surface does**
  (`docs/ARANUM-ENUM-OPERATOR.md:30-42`). The CLI `registry run` path for aranum
  IDs is "not implemented in this checkout" (same doc). So enum parity today is
  partly a wired stub, not a live path.

### The one asymmetry that decides everything

> **aranum can self-describe its ENUMERATION lane (a generated, schema-pinned
> manifest it already publishes *for purplesploit*). It cannot self-describe its
> EXPLOITATION lane (no manifest; per-tool ad-hoc verbs).**

Every option below lives or dies on that asymmetry.

---

## Options

### Option A — "enum vs foothold+" boundary

**aranum owns enumeration/detection/identification; purplesploit owns
foothold, validation, exploitation-chaining, proof, reporting, and multi-surface
orchestration.** aranum stops at "here is the attack surface and what it is";
purplesploit decides what to do about it and proves the outcome.

- **Pros.** Matches both tools' *actual* theses and momentum: aranum's roadmap is
  all detect dispatchers and already pushes exploitation "out of this repo"
  (PLAN-005:401-410); purplesploit's whole reason to exist is validated proof +
  autopwn (ADR-003). The parity surface to automate is then **only the enum
  manifest** — bounded, schema-pinned, already published for this exact purpose.
  Clean ownership: no two tools claim the same job.
- **Cons.** It is not quite where the *code* is today. aranum already ships
  exploitation standalones (activemq/redis/graphql CVEs). Under a strict A, those
  either (i) get re-homed into purplesploit's validated technique world, or (ii)
  stay in aranum as operator-only tools that purplesploit never surfaces — leaving
  a parity gap for the exploit verbs the question explicitly named.
- **Parity/maintenance cost.** **Low for enum, unresolved for exploit.** Enum
  parity reduces to "consume the manifest." Exploit parity needs a separate
  decision (re-home vs. leave out).

### Option B — "purplesploit wraps & automates ALL of aranum"

**Every aranum subcommand/dispatcher/standalone becomes a registry capability,
ideally auto-generated from aranum's introspection so parity is automatic.**

- **Pros.** Maximal parity and per-dispatcher/per-tool addressability: an operator
  could invoke "just `enum-jdwp` against this host" or "the Redis RCE helper" as
  discrete, broker-gated capabilities. If generation worked for *everything*, new
  aranum features would appear in purplesploit with zero adapter code.
- **Cons — and they are decisive.**
  - **"ALL" is only half auto-generatable.** Generation can read
    `dispatchers.json` + `service-metadata.json` for the 83 enum dispatchers. It
    **cannot** read anything for the exploit standalones — there is no manifest,
    and their verbs are per-tool (`gql.py` ≠ `openfire` ≠ `tomcat`). Wrapping
    "all" therefore degenerates into hand-writing an adapter per standalone — i.e.
    exactly the hand-wiring this option was meant to abolish.
  - **It makes purplesploit a thin passthrough and abandons its thesis.** Wrapping
    aranum's exploit verbs 1:1 produces capabilities with *no `proof.v1` receipt,
    no producer/credential contract, no chainability* — the opposite of ADR-003.
    purplesploit would duplicate aranum's CLI instead of adding validation value.
  - **It fights aranum's OPSEC model.** aranum gates writes behind explicit
    `--exploit/--rce/--write` (CLAUDE.md:162-169); a generic wrapper must re-encode
    each gate per tool or risk surfacing a mutating verb as if it were benign.
  - **It multiplies the drift surface.** Vendoring/wrapping every tree makes the
    0.34→0.36 lag bigger and more brittle, across more files, with the same manual
    re-sync.
- **Parity/maintenance cost.** **Low for the enum half, permanently high for the
  exploit half.** Net: a perpetual catch-up — the thing the owner explicitly wants
  to avoid.

### Option C — hybrid: aranum as a capability provider behind a *generated* adapter, driven by a manifest aranum *publishes*

**Keep the conceptual boundary (enum vs. foothold+, Option A) but make enum parity
*automatic by generation*: purplesploit stops hard-coding aranum providers and
instead synthesizes one registry capability per published dispatcher from
aranum's own `dispatchers.json` + `service-metadata.json`. aranum stays a
subprocess-isolated capability provider; purplesploit orchestrates and proves. For
the exploit lane — where aranum cannot self-describe — purplesploit does NOT wrap;
it either re-homes the technique into its validated executor world, or (better)
asks aranum to publish an analogous exploit manifest so that lane becomes
generatable too.**

- **Pros.**
  - **Enum parity becomes structurally automatic** and matches how purplesploit's
    *own* worlds already register (dynamic iteration, `loader.py:36-84`). A new
    aranum dispatcher (`enum-jdwp`, `enum-saltstack`, …) appears in purplesploit on
    the next manifest sync with **no new adapter code** — the stated goal.
  - **It preserves purplesploit's thesis**: generated capabilities carry the enum
    posture straight from `service-metadata.json` (`risk`, `requires_opt_in`,
    `requires_auth`, ports, phase) into `CapabilitySpec.metadata`, so the broker's
    gates apply uniformly and honestly.
  - **It keeps the arm's-length safety boundary** (subprocess-only, secret-safe
    envelope, SHA-pinned read-only subsets) exactly as today.
  - **It turns silent drift into a reviewable delta**: a manifest diff at sync time
    *is* the parity signal.
- **Cons.**
  - Needs a small, durable contract commitment from aranum (keep publishing the
    manifest; add an exploit manifest). That is a cross-repo dependency — but a
    cheap one aranum already half-honors.
  - Generated capabilities are only as good as the manifest's metadata; a
    dispatcher that mis-declares its risk would mis-badge in purplesploit (mitigated
    by a conservative default and the manifest-diff review gate).
  - Per-dispatcher granularity raises catalog size (83+ enum capabilities). Mitigate
    by grouping (one capability per *service category* with the dispatcher as a
    param) and/or keeping the orchestrated `network-enum` sweep alongside the
    granular entries.
- **Parity/maintenance cost.** **Low and bounded for enum (generation + a diff
  gate); explicit and one-time per exploit technique** — which is correct, because
  each exploit *should* earn a `proof.v1` contract rather than be passed through.

---

## Decision — recommendation

**Adopt Option C, with Option A as the conceptual boundary.** Concretely:

> **Boundary (concept) = A:** aranum is purplesploit's **breadth-first
> enumeration/detection/identification engine**; purplesploit is the
> **depth-first validation + foothold + exploitation-chaining + proof + reporting**
> layer and the **single multi-surface operator console**. This is already where
> both codebases' theses and roadmaps point.
>
> **Mechanism (parity) = C:** make enum parity **automatic by generation** from
> the manifest aranum already publishes, and make exploit parity **explicit and
> validated** (re-home into purplesploit's executor world), while pressing aranum
> to publish an exploit manifest so that lane can eventually generate too.

### Answering the owner's three posed options directly

1. **"Does aranum do enum, then purplesploit handles foothold+?"** — **Yes, that is
   the right *conceptual* boundary,** and it is where both tools already lean
   (aranum's 83-dispatcher, 77-read-safe roster and PLAN-005's "exploitation out of
   this repo"; purplesploit's proof/autopwn thesis). But stated alone it is
   incomplete: it does not say *how* enum parity stays current, and it strands
   aranum's existing exploit standalones. C supplies both answers.
2. **"Does purplesploit just wrap and automate all of aranum?"** — **No.** Wrapping
   *all* of aranum is only half-automatable (the exploit lane has no manifest),
   turns purplesploit into a thin passthrough that abandons its `proof.v1` thesis,
   and duplicates aranum's OPSEC gating. Automate the enum lane (which *is*
   self-describing); do **not** wrap the exploit lane.
3. **"Or something else?"** — **This.** Automatic-by-generation for the
   self-describing enum lane; validated-and-explicit for the non-self-describing
   exploit lane; a published manifest as the contract that keeps both low-touch.

### The parity-automation lever (the owner's explicit ask)

**Can aranum self-describe its capabilities?** — **Yes for enumeration, not yet
for exploitation.**

- **Enumeration: already true.** `gen-dispatchers.py:61-80` generates
  `dispatchers.json` from the `enum-*.sh` tree; its schema
  (`dispatchers-1.schema.json:5`) is explicitly *"consumed by purplesploit's
  recon/aranum registry."* `service-metadata.json` adds the posture every
  capability spec needs. **This is the lever.** purplesploit's adapter already
  *reads* `dispatchers.json` — but only to compute a vendoring dependency closure
  (`adapters/aranum.py:96-123`), **not** to generate capabilities. Point that same
  read at capability generation and enum parity becomes automatic.
- **Exploitation: not yet.** The standalones have no manifest and heterogeneous
  verbs. aranum has no top-level "describe my capabilities" command — the
  `introspect/describe/ls` verbs the question cited belong to the GraphQL tool and
  describe a *target*, not aranum (`gql.py:1189-1270`). So the single
  highest-leverage durable action is: **(1) switch purplesploit to a
  manifest-driven generator for enum, and (2) have aranum publish an analogous
  `exploits.json`/`capabilities.json` (same `gen-*.py` pattern) so the exploit lane
  can later generate too.**

Until aranum publishes the exploit manifest, exploit parity is bounded and
deliberate: each exploit technique that matters becomes a first-class purplesploit
validation executor with a receipt — which is where it belongs under ADR-003
anyway.

---

## Concrete next steps for purplesploit (under the recommended model)

Sequenced; each is independently valuable. Sprint-size estimates are rough.

1. **Make the one wired enum path actually run (prerequisite).** Inject a real
   `Runtime.aranum_runner` in at least one stock surface so `aranum/network-enum`
   returns `ran: true` instead of a stub (`ARANUM-ENUM-OPERATOR.md:30-42`). Enum
   parity is meaningless until the orchestrated sweep executes. (≈0.5 sprint.)
2. **Generate enum capabilities from the manifest.** Add a
   `GeneratedAranumEnumProvider` factory in `registry/adapters/aranum.py` that
   reads `dispatchers.json` + `service-metadata.json` and emits one
   `CapabilityProvider` per dispatcher (or per service category with the dispatcher
   as a param), mapping `risk`/`requires_opt_in`/`requires_auth`/`default_ports`/
   `phase` straight into `CapabilitySpec.metadata`. Register them dynamically in
   `loader.register_aranum`, exactly as `register_validation_executors` iterates
   `EXECUTORS` (`loader.py:36-45`). Keep the orchestrated `network-enum` and
   `privesc-enum`/`fleet-privesc` capabilities alongside. (≈1–1.5 sprints.)
3. **Add a manifest-diff parity gate.** A test/`make` target that re-reads the
   vendored manifest and **fails** when the generated capability set changes
   without a reviewed manifest-version bump. This converts today's silent 0.34→0.36
   drift into a visible, reviewable delta and is the actual "no perpetual
   catch-up" guarantee. (≈0.5 sprint.)
4. **Automate the vendor re-sync.** Replace the manual four-step ritual
   (`VENDOR-SYNC.md:81-89`) with a `make vendor-sync` that re-copies the closure,
   regenerates `dispatchers.json`, re-runs the wheel-safety gate, and prints the
   SHA-diff of the read-only privesc subset so the re-audit is forced, not
   optional. Consider a pinned git-submodule/commit over verbatim copy so the
   provenance is a ref, not a prose field. (≈1 sprint.)
5. **File the exploit-manifest request on aranum.** Per the owner directive that
   loopcli/aranum are "ours" — ask aranum to publish a machine-readable manifest
   for the `standalones/` exploit tools (name, service, verbs, write-posture,
   required flags), generated like `dispatchers.json`. This is the lever that makes
   the *exploit* lane generatable later. (aranum-side; ≈1 sprint there.)
6. **Re-home high-value exploits as validated executors, not wrappers.** For the
   exploit standalones that matter operationally (Redis RCE, ActiveMQ CVE,
   Openfire), add purplesploit validation executors that produce `proof.v1`
   receipts and `Credential` producers (ADR-003), rather than shelling aranum's
   exploit verbs. This keeps the foothold+ lane inside purplesploit's thesis.
   (per-technique; prioritize by lab value.)
7. **Document the boundary** in `docs/ARCHITECTURE.md` and the aranum
   `ARANUM-ENUM-OPERATOR.md`: aranum = enum/identify (generated capabilities),
   purplesploit = validate/foothold/chain/report. One sentence each so future
   contributors do not re-litigate it.

---

## Open questions for the owner

1. **Capability granularity.** One generated capability *per dispatcher* (83+
   entries, maximal addressability) or *per service category* with the dispatcher
   as a parameter (smaller catalog)? Recommendation: per-category now, per-dispatcher
   later if operators ask.
2. **Exploit lane destination.** Re-home exploits into purplesploit executors
   (Option A-strict, best for proof), keep them operator-only in aranum, or wait for
   an aranum exploit manifest and generate thin wrappers? Recommendation: re-home
   the high-value few; wait-and-generate the long tail.
3. **Vendoring model.** Keep verbatim-copy vendoring (wheel-self-contained) or move
   to a pinned submodule? Trade-off is packaging simplicity vs. provenance clarity.

---

## Unverified assumptions

- That a stock surface *can* inject a working `aranum_runner` without violating the
  secret-safe envelope — asserted by the adapter design but never exercised live in
  this checkout (`ARANUM-ENUM-OPERATOR.md:30-42`).
- That `service-metadata.json`'s `risk`/`requires_opt_in` fields are complete and
  accurate enough to drive broker gating for *every* dispatcher (spot-checked: 77
  read-safe / 5 aggressive-gated / 1 manual-only; not audited row-by-row).
- That aranum will accept the exploit-manifest request; it is a cross-repo ask, not
  a purplesploit-only change.
- That the CC BY-NC-SA licensing (both repos) remains compatible for continued
  vendoring (asserted in `VENDOR-SYNC.md:14`).

---

## Review gate

Per `/home/net0ruser/.claude/CLAUDE.md` *Model tiering & review*: this is a
non-trivial architecture decision and must be reviewed by an **independent Tier-2
model** (Opus 5 ↔ Sol 5.6 `xhigh` via `/codexrev`, or Daybreak Blue `xhigh` for
the cyber-leaning parts) before any sprint from the *Next steps* list is built. Do
not launch that review from this ADR; it is the named gate the executor clears
first. The integrity guards stay: the manifest-diff gate (step 3), the SHA-pinned
read-only subset re-audit (step 4), and the `proof.v1` receipts for any re-homed
exploit (step 6) are non-negotiable.
