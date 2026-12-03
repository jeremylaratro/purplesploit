# S2a — Web backbone, execution broker + credential resolver: frozen contract — 03DEC2026

Built on S1 (`docs/plans/S1-registry-contract-02DEC2026.md`). S2a adds the
surface-agnostic **execution broker**, the shared **credential resolver**, and the
**composition root** that makes `services.server.build_application` the ONE web app.
Consumers: **S3 (web UI)** and **S4 (TUI)** drive the broker; they do NOT touch the
registry adapters, the validation engine, or `core/module.py` directly. Read this
before wiring a surface.

Packages (all under `purplesploit/services/`):
- `broker.py` — `ExecutionBroker`, `BrokerDecision`
- `credentials.py` — `CredentialResolver`, `ResolvedCredential`, `CredentialResolutionError`
- `registry_api.py` — `RegistrySurface` + `create_registry_router` (HTTP surface)
- `server.py` — `build_application` (composition root) + `_mount_web_surfaces`

> **Hardened 03DEC2026** after an independent security review (2 BLOCKER + 5 HIGH).
> The broker is the web-exposed ENFORCEMENT point; the gates are strict /
> fail-closed / guard-everything (see "Security hardening" at the end).

## 1. Execution broker (`services.broker.ExecutionBroker`)

One component drives the whole S1 lifecycle with the shared gates applied.

```python
from purplesploit.registry import build_registry, Runtime
from purplesploit.services.broker import ExecutionBroker

broker = ExecutionBroker(build_registry(framework), policy=services.policy)
result = broker.run(cap_id, runtime,
                    target_or_finding=..., credential_ref=..., inputs=...,
                    engagement_id=None, confirm_destructive=False,
                    approval_id=None)                   # -> PublicJobResult
surface.render(result.to_dict())      # PUBLIC-only, secret-free by construction
```

`run()` returns a **`PublicJobResult`** (frozen DTO: `capability_id`,
`surface_kind`, `status`, `job_id`, `result`) with **no `.private` accessor**
(HIGH-4). The secret-bearing internal `JobResult` is kept inside the broker;
privileged retrieval is ONLY via `broker.private(job_id)`.

### Constructor
`ExecutionBroker(registry, *, policy=None, jobs=None)`
- `registry` — a built `CapabilityRegistry` (S1 `build_registry`).
- `policy` — optional core `PolicyEngine`. Engagement authorization is **opt-in**:
  enforced only when `policy is not None`, `policy.enforce` is true, AND an
  `engagement_id` is passed to `run`. No policy / no engagement_id ⇒ no policy gate
  (lab-friendly, consistent with insecure-by-default web posture).
- `jobs` — optional `services.validation_jobs.ValidationJobs` for background runs
  (lazily created on first use).

### `run(cap_id, runtime, *, target_or_finding=None, credential_ref=None, inputs=None, engagement_id=None, confirm_destructive=False, approval_id=None) -> PublicJobResult`
Runs `describe() → [gates 1–2] → prepare() → [gates 3a–3b] → submit()`. **Always
returns a `PublicJobResult`; never raises** (one outer guard records unexpected
detail to the private diagnostic sink and returns a fixed `run_failed` code —
HIGH-5). Gates, fail-closed:

1. **Destructive-confirmation gate.** A capability is treated as destructive/mutating
   when `describe().metadata["destructive"]`/`["mutating"] is True` **or** it is a
   known dynamic-variant-mutating technique (`_VARIANT_MUTATING`, currently
   `{"NTLM-RELAY"}` — statically `mutating=False` but `mutating_for(mode=ldap_rbcd)`
   mutates; the broker gates on static metadata before inputs resolve, so this set is
   the fail-safe — HIGH-1). If so and `confirm_destructive is True` is **not**
   satisfied (STRICT — a truthy string/int does not confirm, HIGH-2) ⇒ safe
   *incomplete* (`reason="destructive_unconfirmed"`), nothing runs. Module posture is
   unknown at `describe` time (`None`), so modules are governed instead by the
   risk-based `PolicyEngine`. When confirmed for a mutating/destructive technique, the
   broker lifts `allow_destructive` on a *per-run* `ValidationConfig` copy only (shared
   base untouched) so the engine's own fail-closed `DestructiveConfirmationProvider`
   can proceed.
2. **Validation authorizer gate** (technique world). An **explicit**
   `runtime.authorizer` is REQUIRED (HIGH-1 — a missing one ⇒
   `reason="authorizer_required"`, no implicit `AuthorizedLabProvider(True)`). The
   verdict must be an actual `str` (`type(verdict) is str`) equal to `"approved"` or
   `"not_required"`; a forged-`__eq__` object, any other value, a missing or raising
   verdict ⇒ `reason="authorizer_denied"`. The composition root injects the production
   authorizer (`AuthorizedLabProvider(config.authorized)`).
3. **Engagement authorization.** Bound to the invocation AFTER `prepare`, so policy
   sees the EFFECTIVE execution state (BLOCKER-1/2):
   - **3a target-conflict:** a submitted PRIMARY target (module `RHOST/TARGET/URL/…`
     or a technique `target_host` param) with ANY value outside the authorized target
     context ⇒ `reason="target_conflict"`. The check rejects when `submitted − context`
     is non-empty (a partial `{in_scope, out_of_scope}` overlap is rejected, not only a
     wholly-disjoint set). Broker-level, runs even with no policy.
   - **3b policy** (when `policy` is configured AND `policy.enforce` is true): EVERY run
     is authorized — policy is NOT skipped on a missing `engagement_id` (that fails
     closed via the policy's own `missing_engagement`, BLOCKER-1). First, the broker
     **fails closed on any target-bearing input it cannot classify** into the authorized
     set (`reason="unclassified_target"`) — module destination options
     (`HOSTS`/`TARGET_FILE`/`*PORT*`/`PROXY`/`LISTENER`/`CALLBACK`/`VICTIM`/`RELAY` via
     `_DEST_SIGNAL`, not in `TARGET_KEYS`); `spn`/`share` technique params; any
     non-`target_host` technique param whose NAME signals a destination; and a `free`
     technique param whose VALUE looks host/URL/IP-like (the shipped SHARE-LOOT /
     SIGNING-RELAY `hosts`/`callback_name`/`coerce_victim` params) — so it NEVER
     authorizes only the visible subset (BLOCKER-2(b)). `credential_ref`
     `kdc_host`/`dns_server` overrides (merged onto the config by the executor adapter)
     are folded into the effective target set, so an out-of-scope override is authorized
     (denied), not invisible. Then the `ExecutionRequest` carries a
     **registry-owned risk** (`destructive→critical`, `mutating`/variant-mutating→high,
     else the name-heuristic floor — HIGH-3), `side_effects`, the optional
     `approval_id`, and is authorized against EVERY effective target: module inputs +
     bound target-key defaults + target context + credential domain/dc_ip + the
     `ValidationConfig` `dc_ip`/`domain`/`kdc_host`/`dns_server`/`service_auth_host`/
     `local_auth_host`/`extra_targets` + bound `target_host` params (BLOCKER-2). A
     `PolicyViolation` ⇒ `reason="policy_denied"`, `code=<code>`. A non-raising return
     is NOT implicit authorization — a decision without `allowed is True` (or a
     malformed one) ⇒ `policy_denied`/`code="malformed_decision"` and any reservation it
     took is released (HIGH-2). The reservation is taken immediately before `submit` and
     always released (exception-safe).

   Policy is skipped ONLY when it is absent (`policy is None`) or explicitly disabled
   (`policy.enforce` false, e.g. `PolicyEngine.disabled()`).

**Denied / error envelope shapes** (always `private is None`, nothing in the private store):
- gate denial → `status="incomplete"`, `public={capability_id, status, allowed:false, reason[, code]}`
- `capability_not_found` / `ProviderError(code)` / `prepare_failed` / `already_submitted`
  → `status="error"`, `public={capability_id, status, error_code}`
- `input_invalid` → `status="incomplete"`, `public={capability_id, status, error_code, detail}`
  (`detail` is the S1 `InputValidationError` message, which names fields/choices, never values)

### Discovery passthrough (PUBLIC)
- `catalog(surface_kind=None) -> list[dict]` — S1 `describe_all` projections.
- `describe(cap_id) -> dict`
- `form(cap_id, runtime, target_or_finding=None, credential_ref=None) -> dict` — the
  BOUND schema a surface renders (params/defaults/required/cred_requirements).

### Private-store lifecycle (broker-owned — S1 note #1)
S1's `_PRIVATE_STORE` has no eviction; the broker owns the lifecycle of the jobs it
produced:
- `private(job_id) -> Any` — the out-of-band private products (never serialized).
- `release(job_id)` / `release_all()` — drop private products + stop tracking.
- `tracked_ids() -> list[str]`

### Background (`execution_mode == "background"`)
`submit_background(cap_id, runtime, *, ...) -> Job` runs the lifecycle in a thread via
the **existing** `ValidationJobs` model; `Job.result` holds `PublicJobResult.to_dict()`
(public only) once terminal. S1 runs sync inline; this is where real background
scheduling lives. `interactive_tty` caps are rejected by the module adapter (S2b
supplies non-interactive equivalents) — unchanged.

### `BrokerDecision` (frozen)
`BrokerDecision(allowed, reason="authorized", code="", reservation=None, engagement_id=None)`
— returned by the internal gate; surfaces normally read the `JobResult` instead.

## 2. Shared credential resolver (`services.credentials`)

One component turns an operator credential *selection* into the single
`credential_ref` BOTH worlds consume, plus a `Credential`-like handle.

```python
from purplesploit.services.credentials import CredentialResolver
resolver = CredentialResolver.from_config(validation_config)   # pin to engagement store
resolved = resolver.resolve(selection)                         # -> ResolvedCredential | None
broker.run(cap_id, runtime, credential_ref=resolved.credential_ref, ...)
```

### `CredentialResolver`
- `CredentialResolver(store=None)` / `CredentialResolver.from_config(config)` (reuses
  the existing `CredentialStore`; storage is NOT reinvented).
- `resolve(selection) -> ResolvedCredential | None`. Selection forms:
  - `None` → `None` (unauthenticated run);
  - a `ResolvedCredential` → returned unchanged (idempotent);
  - `{"index": n}` / `{"selector": "user@domain" | "3"}` / a bare string → resolved
    against the store via `validation.identity.resolve_credential` (same selector
    grammar/masking the validation surface uses; a store is required);
  - supplied `{username|user, password|nt_hash|hash|aes_key, domain[, dc_ip]}` → used
    directly.
  - Bad input raises `CredentialResolutionError` (a fixed, secret-free code).

### `ResolvedCredential` (frozen)
- `credential_ref: dict` — the **union** dict passed to `prepare`/`broker.run`. Carries
  BOTH worlds' spellings so each adapter reads only what it knows:
  | material | module key (`_CRED_OPTION_MAP`) | validation key (`_build_config`) |
  |---|---|---|
  | user | `username` | `username` |
  | domain | `domain` | `domain` |
  | password | `password` | `password` |
  | NT hash | `hash` | `nt_hash` |
  | AES key | — | `aes_key` |
  | dc_ip | `dcip` | `dc_ip` |
  | ccache | — | `use_kerberos_cache: true` |
- `handle: Credential` — a runtime-only, secret-bearing `Credential` (for callers that
  need a typed object, e.g. a store upsert). Never serialized.
- `principal`, `domain`, `secret_type` (`password|nthash|aeskey|ccache|none`), `source`
  (`supplied|store`), `has_secret`.
- `to_public() -> dict` — the ONLY surface-safe view: identity + type + source +
  `has_secret`, **never a secret value**.

## 3. Composition root (`services.server.build_application`)

`build_application(*, api_token=None, data_dir=None, allowed_origins=None,
agent_records=None, bind_host=None, insecure=False)` is the ONE web app. It mounts,
under a single `ApplicationSecurity`:
- the module-framework services API (`services.api.create_app`) — unchanged;
- the validation engine surface (`validation_api.create_validation_router`) at
  `/api/v1/validation/*`;
- the registry-driven surface (`registry_api.create_registry_router`) at
  `/api/v1/registry/*`, driven by one `ExecutionBroker` over `build_registry(framework)`,
  sharing the validation surface's credential store. Per the owner's
  insecure-by-default directive and the security review, the broker's engagement
  `PolicyEngine` is **DISABLED by default** (lab-open); it is enabled only via
  `build_application(enforce_policy=True)` / `PURPLESPLOIT_ENFORCE_POLICY`, and only
  then uses the app's `PolicyEngine`. The composition root injects the explicit
  production authorizer for technique runs (`AuthorizedLabProvider(config.authorized)`).

It never imports the legacy `api.server.app`. `app.state` exposes `registry`,
`broker`, `validation` for embedders.

**Security posture:**
- **Fail-closed by default** (`insecure=False`): a ≥16-char token is mandatory — the
  `purplesploit-api` production entry (`main()`) is unchanged.
- **Insecure-by-default + opt-in `--secure` preserved**: pass `insecure=True` (a lab
  entry resolves it via `security.resolve_insecure`) to run with no token / no
  Origin/CSRF guard. The validation web app (`validation_api.build_validation_app`)
  and its `--secure` flag are untouched.

### Registry HTTP surface (`/api/v1/registry`)
- `GET /capabilities[?surface_kind=module|technique]` → `{capabilities, surfaces}`.
- `GET /capability?id=<cap_id>` → the static spec (`describe`).
- `POST /run` body `{id, target?, credential?, inputs?, config?, engagement_id?,
  confirm_destructive?}` → `JobResult.to_dict()`.
  - `module/*` ⇒ `Runtime(framework=…)`; `credential` resolved (supplied; store refs
    use the shared store).
  - `validation/*` ⇒ requires `config.domain` + `config.dc_ip`; output dir is
    server-assigned (no operator paths), cred store shared with the dashboard.
  - fixed secret-free error codes (`PublicError`/`PublicNotFound`), mirroring the
    validation surface; unknown ids return the broker's coded 200 envelope.

## PUBLIC / PRIVATE boundary (inherited, strengthened)

`run()` returns a `PublicJobResult` (no `.private` accessor — HIGH-4); the internal
secret-bearing `JobResult` stays inside the broker and private products stay
out-of-band in S1's `_PRIVATE_STORE`, reachable solely via `broker.private(job_id)`.
The resolver's secret lives only on `credential_ref` + `handle` (passed to `prepare`),
never in any projection. Freeze tests (`tests/unit/services/test_broker_s2a.py`)
prove: module stdout sentinel and operator + recovered (`SENTINEL_LAPS`) credentials
are absent from the broker's public output AND the `RegistrySurface.run` HTTP path,
present only in the broker-held private store; and that the `run()` return value has
no `private`/`release_private` attribute.

## Security hardening (03DEC2026 — 2 BLOCKER + 5 HIGH)

Structural fixes, each with a proving test in `tests/unit/services/test_broker_s2a.py`:

- **BLOCKER-1** — policy is enforced on EVERY run when configured+enforcing; a missing
  `engagement_id` fails closed (`missing_engagement`), never silently executes.
- **BLOCKER-2** — policy is bound to the EFFECTIVE targets (module inputs, target
  context, credential domain/dc_ip, `ValidationConfig` dc_ip/domain, bound
  `target_host` params); conflicting primary-target aliases are rejected. Binding
  happens before reservation (prepare → effective targets → reserve → submit).
- **HIGH-1** — an explicit `runtime.authorizer` is required for technique runs; only
  `approved`/`not_required` pass; missing/malformed/raising ⇒ denied.
- **HIGH-2** — destructive confirmation is strict `is True`; only then (and only for a
  mutating/destructive technique) is `allow_destructive` lifted on a per-run copy.
- **HIGH-3** — a registry-owned risk (`critical`/`high`) is carried into
  `ExecutionRequest.action_risk` so destructive/mutating caps cannot be under-rated by
  the name heuristic into a low-risk contract.
- **HIGH-4** — `run()` returns a public-only `PublicJobResult`; private via
  `broker.private(job_id)` only.
- **HIGH-5** — the whole lifecycle is under one outer guard (detail → private
  diagnostic sink, fixed `run_failed` code); reservation cleanup is exception-safe.

Round-2 verification closed a further 1 BLOCKER + 3 HIGH residuals:

- **BLOCKER-2 (round 2)** — effective-target authorization completed + conflict
  strengthened: (a) `_target_conflict` rejects when `submitted − context` is non-empty
  (partial overlap), not only a wholly-disjoint set; (b) under enforced policy the
  broker FAILS CLOSED (`unclassified_target`) on any target-bearing input it cannot
  classify (free-form module target options, `*PORT*`, `TARGET_FILE`, `spn`/`share`
  params) rather than authorizing only the visible subset; the `ValidationConfig`
  destination fields (`kdc_host`/`dns_server`/`service_auth_host`/`local_auth_host`/
  `extra_targets`) are now folded into the authorized set; (c) the composition root
  defaults the broker's policy to DISABLED (opt-in via `enforce_policy`).
- **HIGH-1 (round 2)** — `_VARIANT_MUTATING` (`{"NTLM-RELAY"}`) treats dynamic-variant
  mutators as mutating/destructive for both the confirmation gate and the risk floor.
  *Long-term fix (routed separately as an engine change):* correct those executors'
  STATIC `mutating` metadata to be conservative. Technique ids found with a dynamic
  `mutating_for` override today: **NTLM-RELAY** only.
- **HIGH-2 (round 2)** — a non-raising policy return is not implicit authorization:
  `allowed is True` is required; missing/false/malformed ⇒ `policy_denied` /
  `malformed_decision`, and any reservation the decision took is released.
- **HIGH-3 (round 2)** — diagnostic rendering (`_safe_repr`/`_safe_detail`) is itself
  exception-safe (a raising `__repr__`/`__str__` cannot escape); `run()` can never raise.

Round-3 verification closed the final residuals:

- **HIGH (authorizer type)** — the authorizer verdict must be an actual `str`
  (`type(verdict) is str`) before the `approved`/`not_required` membership check, so a
  forged-`__eq__` object cannot compare equal to a verdict ⇒ `authorizer_denied`.
- **BLOCKER-shrink (enforced path destination coverage)** — the enforced-mode
  unclassified-target guard now covers the shipped destination-bearing names
  (`_DEST_SIGNAL` gains `PROXY`/`LISTENER`/`CALLBACK`/`VICTIM`/`RELAY`), all
  non-`target_host` technique params whose name signals a destination, and `free`
  technique params whose value looks host/URL/IP-like (SHARE-LOOT/SIGNING-RELAY
  `hosts`/`callback_name`/`coerce_victim`); and `credential_ref`
  `kdc_host`/`dns_server` overrides are folded into the authorized target set.
- **MEDIUM (shutdown signals)** — decided: the boundary catches `Exception` only.
  `SystemExit`/`KeyboardInterrupt` are INTENTIONALLY allowed to propagate (they stop
  the process and are not provider failures; provider/authorizer code must never raise
  them). The `finally` still releases any policy reservation on that path, so no
  reservation leaks even when a `BaseException` propagates. Documented in a code comment
  at the `run()` boundary.

**Future hardening sprint (documented limitation).** COMPLETE engagement-scope
enforcement requires each capability to expose a resolved destination set (all hosts,
`extra_targets`, KDC/DNS, SPN hosts, Nmap `TARGET_FILE`, and ports). Until then the
broker's enforced mode is **fail-closed-or-off**: it authorizes only what it can
classify and refuses the rest (`unclassified_target`), and the default deployment runs
with the engagement policy OFF. S3/S4 and the engine sprint will add per-capability
destination resolution.

## Contract gaps S3 / S4 must know

1. **Destructive is two-layer and strict.** `confirm_destructive is True` is the BROKER
   gate and, only for a mutating/destructive technique, lifts `allow_destructive` for
   that one run. The engine's own per-call `DestructiveConfirmationProvider` still
   governs the actual op. The web/TUI gate (an interactive approve/deny) belongs to the
   surface; `validation_jobs`' `_WebDestructiveConfirmer` remains the background-job
   pause/approve path and is NOT yet wired into `broker.submit_background` (S3/S4 wire
   their own confirmer into the `Runtime`/`ExecutorContext` for interactive mid-run
   approval).
2. **`run()` never raises** (one outer guard — HIGH-5). `InputValidationError` becomes
   an `input_invalid` *incomplete* envelope (with a field-naming `detail`);
   `PolicyViolation` becomes a `policy_denied` envelope; anything unexpected becomes a
   fixed `run_failed` error with detail private. The HTTP surface maps missing/invalid
   request shape to a fixed 422 before the broker.
3. **Policy: fail-closed-or-off.** The composition root defaults the broker's engagement
   policy to **OFF** (lab-open, owner directive); the default `/run` surface therefore
   has no engagement scope to under-enforce. When enabled (`enforce_policy=True` /
   `PURPLESPLOIT_ENFORCE_POLICY`), the broker uses `services.policy` (`PolicyEngine()`,
   enforce=True): EVERY run is authorized (a missing `engagement_id` fails closed via
   `missing_engagement`), targets it cannot classify are refused (`unclassified_target`),
   and the engagement contract must include every effective destination
   (host + dc_ip/domain + extra_targets/KDC/DNS) as scope rules — so many real
   capabilities (any with ports/free-form host lists) deliberately fail closed until the
   future per-capability destination-enumeration sprint lands. The validation-dashboard
   path (`build_validation_app`) is unchanged and does not route through the
   broker/policy.
4. **Credential UPN normalization.** The resolver maps store/supplied identity
   directly; deep UPN/`DOMAIN\\SAM` normalization (`identity.derive_config`,
   `credential_scope` + `KRB5CCNAME`) stays on the validation discover path and is not
   duplicated here. ccache material is not materialized by the resolver (only
   `use_kerberos_cache` is flagged).
5. **Background store lifecycle.** `submit_background` reuses `ValidationJobs` (no
   eviction); a long-lived surface should `broker.release(job_id)` private products
   when done, as the broker owns their lifecycle.
