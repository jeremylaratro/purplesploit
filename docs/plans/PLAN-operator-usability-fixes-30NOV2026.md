# PLAN — operator-usability fixes (no-AI operator) — 30NOV2026

Path: **short path** (3 code items in one area + 1 validation sprint). Base SHA
`870f833`. Repo contract: author `jeremylaratro`, NO Claude attribution (hook-enforced),
PR + squash-merge, local tests are the gate.

## Objective / acceptance criteria

A human operator who installs the tool normally can find AD pathways + SMB/NFS secrets
without AI help. Concretely:

- **AC1 (OP-1) [revised]:** a normal `pip install` can perform **SMB and ADCS** techniques
  out-of-the-box (impacket + certipy-ad are core deps); techniques needing the broader subprocess
  toolchain (nxc/NetExec, bloodyAD, …) report the **exact missing tool** (`missing_dependency:<name>`)
  rather than a false "host unreachable"/`tool_failed`/forgiving-unknown. Proven by an install-smoke
  test (wheel → fresh no-site-packages venv → `pip check` → import libs → console scripts →
  `purplesploit-validate` smoke), not only the unit suite.
- **AC2 (OP-2):** credential-store and executor failures report a **distinguishable, non-secret
  reason/category** instead of a single opaque code — without leaking secret values or filesystem
  paths.
- **AC3 (OP-3):** `run TECHNIQUE --proposal ID` runs with only the proposal (domain/dc-ip/selector
  defaulted from it); `--proposals`/run **stdout is pure JSON** (human banner → stderr).
- **AC4 (OP-4):** SHARE-LOOT `--share-protocol nfs` recovers a **planted secret from a live
  authorized NFS export**, end-to-end.

## Phase 1 — items (evidence, provenance)

| ID | Type | Evidence | Provenance |
|----|------|----------|------------|
| OP-1 | Bug/Gap (BLOCKER) | `python/pyproject.toml` deps = pyyaml/click/dnspython only; impacket/certipy/ldap3 absent. `executors/share_loot.py:349-353` catches `factory()` exceptions and emits `rec("connect",False,"unreachable")`; real exc only in `ctx._private_errors`. Reproduced: operator venv w/o impacket → SHARE-LOOT `connect ok=false`/"unreachable"; adding impacket → 37 files, `observed access yes`. | measured |
| OP-2 | Issue (HIGH) | `cli.py:476-480` `except Exception: {"errors":["credential_store_error"]}`. Reproduced: `CredentialStore.upsert(...)` succeeds in isolation; `creds add` fails with that code because `/dev/tty` open fails under non-interactive shell — real cause hidden. Comment at 477 shows the catch is a deliberate secret-safety guard. | measured |
| OP-3 | Issue (MED) | `cli.py:185-186` `--domain/--dc-ip required=True` on shared parser; `cli.py:520-522` `--proposal requires --as-cred`; proposal JSON already carries `selector`,`domain`,`dc_ip` (schema v4). Banner `now acting as …` printed to **stdout** before JSON (seen in `discover --proposals` and `run` output). | measured |
| OP-4 | Validation gap | GOAD exposes no NFS (2049 closed on .10/.11/.12/.22/.23; `showmount` RPC fail). NFS reader unit-proven only (`test_nfs_reader.py`). | measured |

Pre-existing: none newly discovered; baseline `tests/unit/validation` = **2191 passed** @ `870f833`
(manifest `docs/test-strategy/BASELINE-operator-fixes-30NOV2026*.txt`).

## Phase 2 — triage

| ID | Relevance | Complexity | Tier | Lane |
|----|-----------|-----------|------|------|
| OP-1 | 5 (blocks unaided use entirely) | 3 | P0 | now — Sprint 1 |
| OP-2 | 4 (actively misleads) | 2 | P1 | now — Sprint 1 |
| OP-3 | 3 (friction; workaround exists) | 3 | P2 | now — Sprint 2 |
| OP-4 | 3 (proves NFS half of goal) | 2 | P2 | now — Sprint 3 (validation) |

Out-of-scope (declared, repeated to the peer reviewer): tool-hardening/detection-evasion findings;
deliberate security constants (tty-only secrets, 0600 store, secret-free receipts, opaque loot IDs)
are **features** — do not "fix" them; redesign of the forgiving-viability model.

## Phase 3 — sprint map

- **Sprint 1 — honest dependencies & errors (OP-1, OP-2).** `pyproject.toml`,
  `executors/share_loot.py` (+ any executor masking ImportError), `cli.py` creds error path.
  Exit: normal install usable or names the missing dep; store errors carry a non-secret category;
  no secret/path leak. Branch off `870f833`. Rollback: revert branch.
- **Sprint 2 — proposal ergonomics & clean stdout (OP-3).** `cli.py` arg handling + banner stream.
  Exit: `run --proposal ID` needs no re-supplied binding; stdout pure JSON. Branch off Sprint-1 tip.
- **Sprint 3 — live NFS validation (OP-4).** No prod code. Stand up an authorized
  `nfs-kernel-server` export with a planted secret; run SHARE-LOOT nfs; confirm recovery; tear down.
  Artifact: a live-proof doc under `docs/reviews/`.

## Phase 4 — research (on-disk ground truth)

- OP-1 deps: executors importing heavy libs = `share_loot.py`, `generic_all.py`, `rbcd.py`,
  `probes.py` (impacket/ldap3); certipy used via subprocess + lib. nxc/secretsdump/GetUserSPNs are
  **subprocess** tools (found on PATH), not Python imports — so the Python-dep fix covers
  impacket/ldap3/certipy; subprocess tools remain an install-doc concern (not a pip dep).
- OP-1 error: `ctx._private_errors` already holds the real exception; need a classifier that maps
  `ModuleNotFoundError/ImportError` → a safe `missing_dependency:<name>` surfaced in the receipt
  `errors`/step detail (dep names are non-secret), leaving other excs private.
- OP-2: the broad catch guards against secret-bearing tracebacks (passwords, paths). Safe approach:
  raise/collect a typed error with a **fixed, enumerated, non-secret category** (e.g. `no_terminal`,
  `invalid_value`, `store_io`), never the raw message.
- OP-3: `--proposal` already loads the proposal post-parse (`proposals.py`); defaulting means making
  `--domain/--dc-ip` not-required when `--proposal` present and filling from the loaded proposal,
  erroring only on an explicit mismatch. Banner printed via `print()` to stdout → route to stderr.

## Phase 5 — plan & decisions

### Sprint 1 (OP-1, OP-2)

**D1 — authoritative dependency inventory (OP-1)** *(revised after Phase-5 review; supersedes the
earlier "impacket/ldap3/certipy-ad" and the "impacket-only" sharpening, which conflicted — the
BLOCKER finding).* Measured facts: impacket is the only essential *in-process Python* lib, lazily
imported in `share_loot.py:180` and `nfs_reader.py` (pyNfsClient). `_cleanup_auth.py` only builds
args (no impacket import). certipy and ldap3 are **not** Python imports anywhere — `certipy`/`nxc`
are invoked as **subprocess CLIs** (`probes.py`, `esc8.py`). So:

| Dependency | Kind | Decision |
|-----------|------|----------|
| `impacket` | in-process Python (SMB, tickets, secretsdump lib) | **core dep** |
| `certipy-ad` | pip pkg providing the `certipy` console script (ADCS) | **core dep** (makes ADCS work on a plain install) |
| `pyNfsClient` | in-process Python (NFS) | keep in **`nfs` extra**; honest-error on absence |
| `nxc`/NetExec, bloodyAD, Responder, Coercer, mitm6, krbrelayx | subprocess toolchain | **not pip deps** — `install-ad-toolchain.sh` / Kali prerequisite; honest-error names any missing one |

Options weighed: (1) all-in-one core deps incl. netexec — rejected: netexec pulls a heavy/version-
pinned tree and duplicates the Kali/`install-ad-toolchain.sh` model the effort already uses; (2)
everything in an `[ad]` extra — rejected: a plain install still couldn't do the two commonest
families; (3) **impacket+certipy-ad core, rest as documented subprocess prerequisites with honest
missing-tool errors — chosen.** Flip to (1) only if a fully self-contained `pip install` is later
required. **AC1 is narrowed accordingly** (see resolution record).

**D2 — surfacing a missing dependency (OP-1).** Detect `ImportError/ModuleNotFoundError` at the
executor's import/connect boundary; emit `missing_dependency` with the module name into the
operator-visible `errors`/step detail (module names are not secret). Everything else stays
`unreachable` with the detail still private. Alternative (parse the private error string later) is
rejected — fragile and risks leaking the private text.

**D3 — un-masking store errors (OP-2).** Map known failure causes to a fixed enumerated set of
non-secret categories (`no_terminal`, `invalid_identity`, `invalid_value`, `store_io`); emit
`{"errors":["credential_store_error"],"reason":"<category>"}`. The raw exception is **never**
emitted (keeps the 477 secret-safety guarantee). Alternative (emit the exception text) rejected:
can leak the password/path.

**Test plan S1:** (a) regression `tests/unit/validation` vs the 2191 manifest; (b) new tests:
missing-dep import → `missing_dependency:impacket` (not "unreachable"); creds add with no tty →
`reason:no_terminal`; invalid value → `reason:invalid_value`; **secret-safety test**: a seeded
password/NT-hash never appears in the emitted error dict for any category. (c) **new gate** = the
secret-free-error assertion: shown RED by a deliberate mutation that emits the raw exception, then
restored.

### Sprint 2 (OP-3)

**D4 — proposal defaulting.** When `--proposal` is present: make `--domain/--dc-ip` optional, load
the proposal early, fill missing `domain/dc_ip/selector` from it; if the operator *also* passes one
and it disagrees with the proposal binding, error with a clear mismatch message (keeps the evidence
binding honest). Banner → `sys.stderr`.
**Test plan S2:** (a) regression; (b) `run --proposal ID` with no domain/dc-ip/as-cred succeeds and
binds from the proposal; explicit mismatch errors; `--proposals` stdout parses as JSON with nothing
before `{`. (c) new gate: `N/A — no new gate` (ordinary assertions).

### Sprint 3 (OP-4) — live NFS validation

Stand up `nfs-kernel-server` exporting a temp dir containing a planted GPP-style `cpassword` XML (or
a creds file); run `purplesploit-validate run SHARE-LOOT --share-protocol nfs` against it; assert the
loot engine reports ≥1 usable credential and a proof token; tear the export down. Record a live-proof
doc. **Baseline/benefit = AC4 (binary: recovered or not).** No prod code → regression baseline is the
Sprint-2 integrated suite.

### Baselines
- Regression (S1 & S2): `python -B -m pytest tests/unit/validation` — **2191 passed @ 870f833**
  (`docs/test-strategy/BASELINE-operator-fixes-30NOV2026.txt`). S2 re-baselines at its own base
  (Sprint-1 tip) immediately before its Phase 6.
- Benefit: acceptance criteria AC1–AC4 (binary), re-checked in Phase 8.

### Rollback
Each sprint is its own branch + PR; revert the squash-merge commit to undo a sprint alone.

## Phase 5 peer-review gate: PENDING (Codex daybreak-blue, cyber tier-2, xhigh)

---

## Phase 5 peer-review resolution (Codex daybreak-blue, cyber t2, xhigh — verdict REWORK → resolved)

Review output: `/tmp/codex-out/op-plan-review_20261130_202352_1092317.md`. All findings accepted
(none rejected); resolutions below. Re-size note: OP-1 is now a **packaging change**, so Sprint 1
adopts the install-smoke gate (closer to full-cycle rigor for that sprint).

| # | Sev | Finding | Resolution |
|---|-----|---------|-----------|
| 1 | BLOCKER | contradictory dep decision; `_cleanup_auth` does not import impacket | Fixed D1 → one authoritative table (impacket+certipy-ad core; pyNfsClient `nfs` extra; nxc/etc. subprocess prereqs). AC1 narrowed. |
| 2 | HIGH | subprocess-tool absence not surfaced (`_ABSENT_MARKERS` only in `first_successful`) | **New OP-1b:** classify ENOENT at `SubprocessRunner` (use `errno==ENOENT`, not string parse) → `missing_dependency:<tool>`; map fixed tool names. Tests: `certipy`, `nxc`, one impacket console entry. |
| 3 | HIGH | ImportError boundary/tests incomplete (connect, discovery, base.py:700 → `executor_exception`; pyNfsClient) | One safe classifier at **all three** boundaries; name from `ImportError.name`, allowlist, never `str(exc)`/`exc.path`. RED tests: impacket, pyNfsClient, and a post-connection import failure. |
| 4 | HIGH | OP-2 enum incomplete; `from_config` outside guard | Exhaustive enum: `no_terminal, invalid_identity, invalid_value, store_corrupt, invalid_index, not_exportable, destination_exists, store_io, unexpected`; classify at operation boundaries; validate against enum before serialize; **move store construction inside the guard**. |
| 5 | MED | secret-gate RED mutation insufficient (normal excs carry fixed strings) | RED proof injects an exc whose message carries a **sentinel secret + sentinel absolute path**; mutate handler to serialize raw msg; assert failure across parsed response **and stdout and stderr**. |
| 6 | HIGH | "proposal only" unachieved for non-default proposals (NFS/retention/KDC/cleanup/external store); `accept()` rejects mismatched defaults | **AC3 narrowed + structural:** default domain/dc-ip/selector/output for the common (default-context) proposal; for ALL proposals, `discover --proposals` emits a **complete, copyable `run_command`** carrying every required flag, so copy-paste always works. Target/param overrides stay prohibited. No silent honoring of conflicting overrides → mismatch errors. |
| 7 | MED | conditional parser requiredness underspecified (shared parent parser) | **Two-stage parse:** detect `--proposal` first; relax `--domain/--dc-ip` **only** for `run+--proposal`; keep explicit-presence metadata (distinguish omitted vs set) for mismatch checks. Tests: every non-proposal command still rejects missing domain/dc-ip. |
| 8 | MED | fresh evidence binding not covered | Add CLI-level **stale-evidence test**: `proposal_stale` returned, executor never called. `accept()` fresh-probe + digest stays mandatory after defaulting. |
| 9 | HIGH | OP-4 proof not independent (same executor; token binds public listing only) | Fresh isolated output/store + **unique synthetic canary** (principal+plaintext); independently read the private loot/credential store and compare exact values; add a **server-side observation** (NFS audit/read of the fixture). Record NFSv3/rpcbind config, `[nfs]` install, reserved-port privilege, versions. |
| 10 | HIGH | NFS teardown not fail-safe | Isolated disposable export; `/etc/exports.d` stanza restricted to the test client, **ro + root_squash**; unconditional `trap`/`finally` that unexports, removes stanza+fixture, `exportfs -ra`, and verifies `exportfs -v` **and** client `showmount` no longer expose it; stop services only if the sprint started them. |
| 11 | HIGH | baseline doesn't test the install claim | **Install-smoke gate (AC1):** build wheel, install into fresh `--no-site-packages` venv, `pip check`, import impacket+certipy, verify console scripts, smoke `purplesploit-validate`; run the supported-Python matrix or narrow it explicitly. Validation-unit baseline retained. |
| 12 | SOUND | banner→stderr, fixed enum, pyNfsClient in `nfs`, defaulting-with-`accept()` | Endorsed; kept. |

**Gate status: GREEN by incorporation** — no finding left unresolved; none required rejection. A
confirmatory re-review was weighed and deferred to the **Phase-6 independent diff review** (the diff
is the higher-value artifact and the fixes were adopted verbatim) — recorded here as the authorizer
decision, within the 3-round budget.

## Revised sprint map

- **Sprint 1 — honest deps & errors.** `pyproject.toml` (impacket+certipy-ad core); ImportError
  classifier at connect/discovery/base boundaries; ENOENT classifier at `SubprocessRunner`; OP-2
  exhaustive enum + store-construction-in-guard. Gates: validation-unit regression (2191) + the
  secret-free-error RED gate + the **install-smoke** gate.
- **Sprint 2 — proposal ergonomics.** Two-stage parse; complete copyable `run_command`; banner→
  stderr; stale-evidence + non-proposal-still-required tests.
- **Sprint 3 — live NFS validation.** Canary fixture + independent store comparison + server-side
  observation + fail-safe teardown; live-proof doc.

## Phase 6 diff-review resolution (Codex daybreak-blue — REWORK → resolved, re-scoped)

Review: `/tmp/codex-out/op-sprint1-review_20261130_204556.md`. Two blockers exposed that the
subprocess-tool honest-error surface is structurally bigger than a short-path sprint:

- **BLOCKER (certipy):** code invokes `certipy-ad` (129 sites) but the `certipy-ad` package installs
  the `certipy` binary → ADCS fails on a plain install. **New item OP-5.**
- **BLOCKER (dead helper):** `missing_dependency_from_result` had no production callers; wiring
  subprocess ENOENT honestly needs a structural interception across ~209 runner sites +
  `first_successful`. **This is OP-1b.**

**Re-size decision:** Sprint 1 keeps the correct, self-contained parts — **impacket core dep +
OP-1a (Python-ImportError honest-error) + OP-2 (error enum)**. **OP-1b (subprocess ENOENT honesty)
and OP-5 (certipy command-name resolver) move to a new Sprint 1b**, done structurally. Removed the
dead `missing_dependency_from_result`, `RunResult.missing_tool`, and the SubprocessRunner ENOENT
branch from Sprint 1 (they belong with their callers in 1b). **AC1 is narrowed for Sprint 1 to: a
plain install performs SMB out-of-the-box; impacket+certipy-ad are declared (certipy's command-name
fix lands in 1b, completing ADCS-on-plain-install).**

Med/low findings (all fixed in Sprint 1): FileExistsError→`destination_exists` scoped to the export
boundary only (else `store_io`); the secret gate now captures **stdout AND stderr** (re-proven RED
against a stderr-leak mutation); `creds add` no-terminal test **monkeypatches** the `/dev/tty` open
(no reliance on the runner lacking a tty); both updated contract tests restored to **exact** dict
equality; added a base-executor-boundary ImportError receipt test and a SHARE-LOOT **discovery-time**
ImportError test.

## CI-driven decision reversal (30NOV2026): certipy-ad is NOT a core dep

PR #312's `quality-security` (pip-audit) failed: `certipy-ad==4.8.x` hard-pins the vulnerable
`pyasn1==0.4.8` (12 advisories), dragging a known-vulnerable transitive pin into a plain install.
impacket is flexible (`pyasn1>=0.2.3`) and resolves to a patched `pyasn1 0.6.5`. Since certipy is
invoked as a SUBPROCESS CLI (not imported), it belongs on PATH, not in our wheel's dependency tree.
**Decision: core dep = `impacket` only.** certipy (ADCS) joins nxc/bloodyAD as a documented Kali /
`install-ad-toolchain.sh` PATH prerequisite; its presence/absence is handled by the OP-5 alias +
honest missing-tool error in Sprint 1b. AC1 for Sprint 1 is therefore: **SMB works on a plain
install** (impacket resolves, pip-audit clean); ADCS-on-plain-install is delivered once certipy is on
PATH + OP-5 lands. Also: removed the 2286-line node-id baseline artifact and renamed the test secret
sentinel to a non-hex canary (both were GitGuardian false positives).
