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

## 1. Execution broker (`services.broker.ExecutionBroker`)

One component drives the whole S1 lifecycle with the shared gates applied.

```python
from purplesploit.registry import build_registry, Runtime
from purplesploit.services.broker import ExecutionBroker

broker = ExecutionBroker(build_registry(framework), policy=services.policy)
result = broker.run(cap_id, runtime,
                    target_or_finding=..., credential_ref=..., inputs=...,
                    engagement_id=None, confirm_destructive=False)   # -> JobResult
surface.render(result.to_dict())      # PUBLIC-only, secret-free by construction
```

### Constructor
`ExecutionBroker(registry, *, policy=None, jobs=None)`
- `registry` — a built `CapabilityRegistry` (S1 `build_registry`).
- `policy` — optional core `PolicyEngine`. Engagement authorization is **opt-in**:
  enforced only when `policy is not None`, `policy.enforce` is true, AND an
  `engagement_id` is passed to `run`. No policy / no engagement_id ⇒ no policy gate
  (lab-friendly, consistent with insecure-by-default web posture).
- `jobs` — optional `services.validation_jobs.ValidationJobs` for background runs
  (lazily created on first use).

### `run(cap_id, runtime, *, target_or_finding=None, credential_ref=None, inputs=None, engagement_id=None, confirm_destructive=False) -> JobResult`
Runs `describe() → [gates] → prepare() → submit()`. **Always returns a `JobResult`;
never raises** for a gate/prepare/submit outcome, so a surface renders
`JobResult.to_dict()` uniformly. Gates, fail-closed, applied in order:

1. **Destructive-confirmation gate.** If `describe().metadata["destructive"] is True`
   or `["mutating"] is True` and `confirm_destructive` is not `True` ⇒ a safe
   *incomplete* result (`reason="destructive_unconfirmed"`), nothing runs. Module
   posture is unknown at `describe` time (`None`), so modules are not gated here —
   module destructive posture is governed by the risk-based `PolicyEngine`
   (`classify_risk`) when an engagement is supplied. When confirmed for a
   **technique**, the broker lifts `allow_destructive` on a *per-run* `ValidationConfig`
   copy (the shared base is never mutated) so the engine's own fail-closed
   `DestructiveConfirmationProvider` can proceed.
2. **Validation authorizer gate** (technique world only). Consults
   `runtime.authorizer` (or `AuthorizedLabProvider(config.authorized)` when unset); a
   `"denied"` verdict ⇒ safe incomplete (`reason="authorizer_denied"`). A misbehaving
   authorizer is treated as denied.
3. **Engagement authorization** (opt-in). Builds an `ExecutionRequest`
   (`module_path` = module path for modules / cap id for techniques; targets derived
   from `target_or_finding` + credential domain/dc_ip) and calls
   `policy.authorize(..., reserve=True)`. A `PolicyViolation` ⇒ safe incomplete
   (`reason="policy_denied"`, `code=<violation code>`). A granted reservation is
   released when the run finishes.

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
the **existing** `ValidationJobs` model; `Job.result` holds `JobResult.to_dict()`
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
  sharing the app's `PolicyEngine` and the validation surface's credential store.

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

## PUBLIC / PRIVATE boundary (inherited, not weakened)

The broker only ever returns `JobResult`; `to_dict()` emits `public` only. Private
products stay out-of-band in S1's `_PRIVATE_STORE`, reachable solely via the
broker's `private(job_id)`. The resolver's secret lives only on `credential_ref` +
`handle` (passed to `prepare`), never in any projection. Freeze tests
(`tests/unit/services/test_broker_s2a.py`) prove: module stdout sentinel and operator
+ recovered (`SENTINEL_LAPS`) credentials are absent from the broker's public output
AND the `RegistrySurface.run` HTTP path; present only in the broker-held private store.

## Contract gaps S3 / S4 must know

1. **Destructive is two-layer.** `confirm_destructive=True` is the BROKER gate and, for
   a technique, lifts `allow_destructive` for that one run. The engine's own per-call
   `DestructiveConfirmationProvider` still governs the actual op. The web/TUI gate
   (an interactive approve/deny) belongs to the surface; `validation_jobs`'
   `_WebDestructiveConfirmer` remains the background-job pause/approve path and is NOT
   yet wired into `broker.submit_background` (S3/S4 wire their own confirmer into the
   `Runtime`/`ExecutorContext` if they need interactive mid-run approval).
2. **`run()` never raises.** `InputValidationError` becomes an `input_invalid`
   *incomplete* envelope (with a field-naming `detail`), not an exception — a form
   surface re-renders from that. `PolicyViolation` becomes a `policy_denied` envelope.
   The HTTP surface maps missing/invalid request shape to a fixed 422 before the
   broker.
3. **Policy is opt-in.** Without `engagement_id` (or without an enforcing policy) there
   is no engagement authorization — the broker still applies the destructive +
   authorizer gates. A surface that needs engagement scoping must pass `engagement_id`.
4. **Credential UPN normalization.** The resolver maps store/supplied identity
   directly; deep UPN/`DOMAIN\\SAM` normalization (`identity.derive_config`,
   `credential_scope` + `KRB5CCNAME`) stays on the validation discover path and is not
   duplicated here. ccache material is not materialized by the resolver (only
   `use_kerberos_cache` is flagged).
5. **Background store lifecycle.** `submit_background` reuses `ValidationJobs` (no
   eviction); a long-lived surface should `broker.release(job_id)` private products
   when done, as the broker owns their lifecycle.
