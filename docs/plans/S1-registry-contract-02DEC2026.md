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

`JobResult.to_dict()` is the ONLY serialization path a surface uses; it emits
ONLY `public`. Secret products live on `JobResult._private` (`.private`) and are
NEVER serialized.

- **technique**: adapter calls `ValidationExecutor.run_composable` (NEVER
  `execute`); extracts ONLY the public `receipt` into `public`. The whole
  `ComposableResult` (reveals/capabilities/teardown) is `_private`.
- **module**: adapter emits a fixed typed projection (`success, outcome,
  exit_code, tool, command[redacted], error[scrubbed], observation_count,
  artifact_refs, timestamps`). Raw `stdout/stderr/output/data/raw_result/parsed`
  and observation bodies stay `_private`. A NEW secret in plain stdout therefore
  cannot reach a surface (the framework redactor only knows sensitive NAMES).

Freeze-gate tests prove both (sentinel absent from public, present privately) and
that two concurrent module runs with distinct target/credential refs do not
cross-contaminate (`tests/unit/registry/test_gate_*`).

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
  job protocol: it already splits public/private and serializes only `public`;
  `status` values are `complete|incomplete|success|failed|error|running`.
  Background/interactive_tty execution modes are described but S1 runs `sync`
  inline — the broker owns real background/job scheduling.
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
   inline result. (Spike: `adapters/aranum_spike.py`, throwaway.)
2. **Module `error` is the one free-text public field.** It is framework-generated
   and scrubbed of the invocation's known secret values, but a module that puts a
   brand-new secret into `error` (not stdout) would surface it. Convention: raw
   output belongs in stdout/data (private), not `error`. S2a's broker may want a
   stricter error allowlist.
3. **Module public projection is minimal by design.** Structured results
   (parsed hosts/shares/findings) are private. Surfaces that need to render them
   must consume observations through a redaction-aware channel S2a provides — the
   registry does not expose observation bodies publicly.
4. **Validation params need ctx+finding; describe() is param-less** for both
   non-aranum worlds. Surfaces must call `prepare()` to get a renderable form.
