# PLAN — aranum live enum + manifest-driven capability generation (11DEC2026)

Implements the recommendation in `docs/adr/ADR-ARANUM-PURPLESPLOIT-SEPARATION-11DEC2026.md`
(owner approved the full model). Base: `main` @ v8.4.0 (vendored aranum 0.36.0).

Goal: (1) aranum enumeration actually RUNS through purplesploit on stock surfaces
(today `aranum/network-enum` returns `ran:false` — no runner injected); (2) enum
parity becomes AUTOMATIC — registry capabilities are generated from aranum's
published `dispatchers.json` + `service-metadata.json`, so a new aranum dispatcher
appears in purplesploit with no code change.

## Sprint 1 — make enum live (default aranum runner)

Problem: `AranumNetworkEnumProvider._run` only executes when `runtime.aranum_runner`
is injected (spike/tests); on stock surfaces it is `None` → `status:"running",
ran:false`. (`registry/adapters/aranum.py:650,704`.)

Design: when no runner is injected, fall back to a DEFAULT real runner that drives
the **vendored** orchestrator, so it uses the vendored 0.36.0 and needs no external
install:
- `aranum run -i ...` is literally `bash auto-enum.sh -i ...` (aranum.py:52); the
  vendored `auto-enum.sh` accepts the same `-i/-o/-d/--dc-ip/-u/-p` flags
  network-enum already builds (`auto-enum.sh:161-170`).
- `_default_aranum_runner(argv)`: if `shutil.which("aranum")` → run the installed
  CLI (full fidelity); else rewrite `argv[:2]` (`aranum run`) → `bash <vendored
  auto-enum.sh>` and run via `SubprocessRunner`. Missing `bash`/tool → forgiving
  `inconclusive`, never a crash. Runner result stays PRIVATE (argv carries `-p`).
- Wire the fallback inside `_run` (use injected runner if present, else the default).
  Public envelope unchanged (status/ran/findings_ref only).

Tests: injected-runner path still works; default-runner path returns `ran:true` with
a private result when the orchestrator is reachable (drive a stub `auto-enum.sh` /
assert the argv rewrite), and `inconclusive` when unreachable. No secret in public.

## Sprint 2 — manifest-driven enum capability generation

Add `GeneratedAranumDispatcherProvider` + a factory that reads vendored
`dispatchers.json` (81 dispatchers) + `service-metadata.json` (`services`: risk,
default_ports, phase, opt-in/aggressive, auth) and emits ONE registry capability per
dispatcher (id `aranum/enum/<name>`), mapping metadata into `CapabilitySpec.metadata`
(risk/requires_opt_in/requires_auth/default_ports/phase). Register them in
`loader.register_aranum` alongside the existing network-enum/privesc-enum (which stay
as the orchestrated path). Generation reads only vendored data (offline, secret-free);
a malformed/absent manifest yields zero generated capabilities (forgiving), never a
crash. Execution of a single dispatcher reuses the same vendored-orchestrator runner
scoped to that dispatcher's service (or is identify-only metadata in this sprint if
single-dispatcher invocation needs an aranum entrypoint that is not vendored — decide
from auto-enum.sh's `--only`/service-filter capability during implementation).

Tests: generated capability count == dispatchers.json count; each generated spec
carries the service-metadata fields; the existing manifest parity gate extends to the
generated set so drift stays visible; registration is idempotent and offline.

## Gates
Per sprint: regression (full `tests/unit`), new-behavior tests above, and a
cross-family (Codex) diff review before merge. Ship as v8.5.0.
