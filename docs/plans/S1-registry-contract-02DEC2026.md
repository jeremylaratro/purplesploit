# S1 — Capability registry + routing engine: frozen contract — 02DEC2026

Foundation for the unified-purplesploit effort (PLAN-UNIFIED-PURPLESPLOIT-02DEC2026).
Package: `purplesploit/registry/`. This is the API S2a (web backbone / broker /
cred resolver / job protocol), S3 (web parity), S4 (TUI parity), and S5 (aranum
vendoring) build on. Consumers: read this before wiring a surface.

## Lifecycle (describe → prepare → submit)

```python
from purplesploit.registry import build_registry, Runtime
reg = build_registry(framework)                     # enumerates both worlds + aranum spike
spec     = reg.describe("validation/LAPS")           # CapabilitySpec: STATIC, coarse
prepared = reg.prepare("validation/LAPS", runtime, target_or_finding, credential_ref)
#          -> PreparedCapability: BOUND schema + defaults (params knowable only now)
result   = prepared.submit({"target_host": "dc01"})  # -> JobResult: typed PUBLIC envelope
```

- `describe()` returns a `CapabilitySpec` (`id`, `name`, `category`,
  `surface_kind ∈ {module,technique,aranum}`, `execution_mode ∈
  {sync,background,interactive_tty}`, `cred_requirements`, coarse `metadata`).
  **No params** for validation/module worlds here — they are not knowable
  without ctx+finding (validation) / a constructed Framework (module).
- `prepare(runtime, target_or_finding, credential_ref)` binds the live runtime
  and returns a `PreparedCapability` exposing `schema()` (bound
  `CanonicalParamSpec`s), `defaults()`, `required_names()`, `cred_requirements`.
- `PreparedCapability.submit(inputs)` validates `inputs` against the bound schema
  (unknown keys, required-without-default, choices, scalar coercion), then
  executes once and returns a `JobResult`.

## `Runtime` (one container, both worlds)

| field | world | notes |
|-------|-------|-------|
| `framework` | module | a live core `Framework` (required for module caps) |
| `validation_config` | technique | base `ValidationConfig` (domain + dc_ip required) |
| `command_runner` | technique | injected `CommandRunner`; default `SubprocessRunner` |
| `authorizer` | technique | injected `AuthorizationProvider`; default `AuthorizedLabProvider` |
| `output_dir` | technique | receipts/ccache dir |
| `aranum_runner` | aranum | injected `run(argv)->dict` (spike/tests) |

`target_or_finding`: module → a target dict `{type,ip|url,name}`; technique → a
`NormalizedFinding`, a raw aranum finding dict (auto-mapped), a `{host,entity}`
dict, or a bare host; aranum → a scope dict `{nmap_input,output_dir}`.
`credential_ref`: module → cred dict `{username,password,domain,hash,...}`;
technique → merged onto the config (`domain,dc_ip,username,password,nt_hash,...`).

## Canonical param schema (the superset)

`CanonicalParamSpec(name, kind, description, required, default, choices,
rationale, source, secret)`. `kind` is the closed union of core scalar short
forms (`str,int,bool,path,url,ip,port,list`) and the validation semantic kinds
(`principal_name,computer_name,escalation_target,target_host,spn,share,free`).
`default` is always a non-secret default. Reconcilers:
`from_module_option(name, option)` and `from_validation_paramspec(spec)`.

## PUBLIC / PRIVATE boundary (enforced in code — do not bypass)

Hardened after independent review (2 BLOCKER + 4 HIGH + 2 MEDIUM). The envelope
handed to surfaces (`JobResult`) has **NO private member** — private products are
stored out-of-band in a process `_PrivateStore` keyed by `job_id`, reachable only
via `JobResult.private` (HIGH-4). So `to_dict()`, `dataclasses.asdict`, `vars`,
and web encoders are all safe by construction, not just the blessed path.

- **technique**: adapter calls `ValidationExecutor.run_composable` (NEVER
  `execute`), wrapped in try/except (exception text stays private). The public
  payload is a **sanitized receipt projection**, not the raw receipt: technique/
  class/terminal_kind/mutating come from the executor CLASS; identity is reduced
  to an allowlist of scalar fields; errors collapse to controlled codes
  (`error_codes`); step names are private (only `steps_ok` bools + `step_count`).
  The whole `ComposableResult` (receipt + reveals/capabilities/teardown) is
  private (HIGH-2).
- **module**: the public projection exposes ONLY fixed enums/numbers + an OPAQUE
  `error_code` + validated ISO timestamps: `{capability_id, success, outcome(enum),
  exit_code(int|None), observation_count, error_code, started_at, finished_at}`.
  Every module-controlled string — `stdout/stderr/output/data`, `argv_display`,
  `tool`, artifact paths, framework `error`, exception text, observation bodies —
  stays private (BLOCKER-2). Allowlisting keys was not enough; a module controls
  its result VALUES.
- **secret inputs/defaults**: `CanonicalParamSpec` forces a secret param's PUBLIC
  default to `None` (BLOCKER-1) — a persisted secret option default or a
  credential-derived value never appears in `schema_dicts()`/`defaults()`/a form.
  The real pre-bound value lives in a private binding map on `PreparedCapability`;
  the public spec shows only `resolved=True`.

Round-3 structural guarantees (one mechanism each, not per-site patches):
- **secret classification has ONE source of truth** — `core.secrets.is_secret_key`
  (covers password/token/secret/api_key/private_key/client_secret/webhook/
  **authorization**/**cookie**/hash). The registry keeps no local heuristic, and
  `from_module_option` also honors explicit per-option `secret` metadata.
- **executor public identity is built from VALIDATED OPERATOR INPUTS** captured at
  `prepare` (finding host + operator domain/dc_ip), NOT the provider's
  `target_identity()` return — a secret in an allowlisted identity field cannot
  leak (HIGH-1).
- **one provider-boundary guard** (`spec.provider_guard`): every provider/runtime
  call (module & executor construction, `param_specs`, `describe`, the aranum
  runner) runs through it; any exception becomes a coded `ProviderError`
  (`describe_failed`/`prepare_failed`/...), detail only in a private diagnostic
  sink via `record_diagnostic`. Input coercion emits controlled codes
  (`invalid_integer`/`invalid_port`/`invalid_boolean`) that never echo the value
  (HIGH-2).
- **precedence is explicit**: submitted input > invocation target/credential >
  persisted default. Invocation prebindings are applied to the fresh module
  instance before execution, so a persisted `RHOST`/`PASSWORD`/`HASH` cannot beat
  the invocation (HIGH-3).
- **the throwaway aranum spike is NOT in the default build** (`include_aranum`
  defaults `False`); even when enabled it exposes only a coded status + a
  registry-owned findings ref, keeping the entire runner result private (BLOCKER-2).
- `RegistryDriver.run` passes inputs straight through (MEDIUM): a falsy non-`None`
  argument is rejected, not coerced.

Freeze-gate tests (`tests/unit/registry/test_gate_*`, `test_review_fixes.py`)
prove absence-from-public + presence-privately for: executor reveal, module
stdout, module exec-fields (argv/tool/artifact/error), exception text, secret
defaults, credential password in a form, executor receipt errors/identity, and
generic serialization (asdict/vars); plus two-concurrent-run isolation and the
one-shot replay guard.

## One-shot lifecycle + input validation

A `PreparedCapability` is submit-once (HIGH-3): after successful input validation
the capability is atomically claimed under a lock; any later submit (sequential
OR concurrent) raises `ReplayError`. `submit(None)` means "no inputs"; a falsy
non-`None` argument (`[]`/`""`/`0`) is rejected, and booleans accept only an
explicit true/false vocabulary (MEDIUM-1). Required fields are satisfied by a
public default OR a private pre-bound context value (HIGH-1), so a module with
required `RHOST`/`USERNAME` validates under `submit({})` when a target+credential
were supplied to `prepare()`.

There is NO import-time process-global registry (MEDIUM-2): build one explicitly
via `loader.build_registry(framework)` (the composition root).

## Per-invocation session isolation (module world)

`prepare()` yields a per-invocation **Framework VIEW** (shallow copy with its own
fresh `Session`, background-jobs registry, record lock, log buffer) carrying only
this invocation's target + credential. The shared global `Framework.session`
selection is never mutated. Operator-supplied inputs are set as **locked**
options so context auto-population cannot overwrite them.

## Notes for downstream sprints

- **S2a (shared cred resolver + job protocol):** `credential_ref` is currently a
  plain dict merged per world. A shared resolver should produce that dict (and a
  `Credential`-like handle) and feed `Runtime`. `JobResult` is the seed of the
  job protocol: a public-only DTO + `job_id`, with private products held
  out-of-band keyed by `job_id` (`JobResult.private`, `release_private()`).
  `status` values are `complete|incomplete|success|failed|error|running`.
  Background/interactive_tty execution modes are described but S1 runs `sync`
  inline — the broker owns real background/job scheduling AND the lifecycle of
  the private store (the S1 store is a simple in-process dict with no eviction).
- **S3/S4:** drive the registry via `purplesploit/registry/drivers.py`
  (`RegistryDriver` + `render_{cli,tui,web}_*`). A surface renders `schema()` as a
  param/cred form and shows only `JobResult.to_dict()`.
- **execution_mode:** validation listener trio (COERCION/NTLM-RELAY/
  UNCONSTRAINED-DELEG) are marked `background`; module interactive ops
  (`input()`) are marked `interactive_tty` at prepare — S2b supplies
  non-interactive configured equivalents.

## Where the lifecycle did NOT fit cleanly (adapter leaks / findings)

1. **aranum is orchestration, not a leaf.** Its `submit` returns a findings-path
   by reference, not a receipt or a module projection — a third result shape.
   S5 should treat the aranum enum as an orchestration SOURCE feeding the
   registry (hybrid discover), not an ordinary leaf whose submit returns an
   inline result. The throwaway spike (`adapters/aranum_spike.py`) is NOT
   registered by default anymore — its contract fit is validated + documented;
   S5 builds the real, secret-safe provider.
2. **Module public projection is intentionally minimal.** After BLOCKER-2 the
   public module envelope carries NO module-controlled string at all — not even a
   framework `error` (opaque `error_code` only). Structured results (parsed
   hosts/shares/findings), argv, tool, and artifact paths are private. Surfaces
   that need to render them must consume them through a redaction-aware,
   framework-OWNED typed execution record that S2a provides with provenance — the
   registry will not surface `result["execution"]` verbatim.
3. **Pre-existing CORE issue to flag (NOT fixed here — later sprint):**
   `validation/proof.py` (`build_receipt`, ~L194) serializes receipt `errors`
   strings and identity fields VERBATIM into the on-disk `proof.v1` receipt. The
   registry adapter now sanitizes these for the PUBLIC envelope, but the receipt
   artifact itself (and `ComposableResult.receipt`) still contains verbatim
   free-text. A core sprint should make the receipt builder intrinsically
   secret-free (controlled error codes + allowlisted identity at the source).
4. **Validation params need ctx+finding; describe() is param-less** for both
   non-aranum worlds. Surfaces must call `prepare()` to get a renderable form.
5. **aranum run output is now fully private** in the spike (the runner result,
   including any `summary`, stays out-of-band); the public envelope carries only
   a coded status + a registry-owned findings ref. S5 should keep this posture
   and derive any public counts from parsed, validated enumeration output.
