# PLAN — LOCAL-PRIVESC enumeration shim + SHARE-LOOT local-path crawl (02DEC2026)

**Path:** full cycle (2 items, cross-module, **Sprint 1 adds a new remote-exec surface
= contract change** → peer review required). **Release:** one combined **v7.7.0** (two
features = minor). **Author/VC contract:** `jeremylaratro`, no Claude attribution,
squash-merge via `gh api`, verify `origin/main` advanced *before* any branch delete
(repo `CLAUDE.md` + git-cleanup discipline).

---

## Phase 0 — Frame

- **Repo:** `/srv/share/dev/purplesploit` (work dir `python/`). Git root is the repo root.
- **Base SHA:** `7db3a3d` (= `v7.6.0`, `main == origin/main`, clean tree).
- **Governing contracts:** repo `CLAUDE.md` (authorship/attribution, enforced by 3 hook
  layers — never `--no-verify`); validation engine = IOC25, `proof.v1` **secret-free**
  receipts, `SecretReveal` is live-display-only and never serialized.
- **aranum** (`/srv/share/dev/aranum`, our repo): the privesc-enum source we shim.

## Phase 1 — Objective & gaps

**Objective (acceptance criteria, not a metric):**
1. An operator can run **privesc enumeration across discovered hosts** over SSH (Linux)
   / WinRM (Windows) from the validator, driven by **aranum's own enum scripts**, and
   get per-host **vector findings + a `proof.v1` receipt** — identification only, no
   exploitation.
2. An operator can point SHARE-LOOT at a **share they already mounted locally** and have
   it crawled with the **same containment guarantees** as mount-mode, without the tool
   mounting or unmounting anything.

| ID | Type | Evidence (provenance) |
|----|------|----------------------|
| **BUG-0** | Bug (high) | SHARE-LOOT `mount` mode requires the **whole process to run as root**: `_mount_argv` emits bare `mount.cifs`/`mount.nfs` and `_umount` bare `umount`/`umount -l` (`mount_reader.py:263-275, 323-326`, measured) — all need `CAP_SYS_ADMIN`. Operators install the CLI in a **user venv**; `sudo <venv-cli>` runs root's interpreter, not the venv's, so whole-process-root is impractical → **mount-mode is effectively unusable**. Fix: elevate only the mount/umount *syscall* via `sudo -n`, keep the Python/crawl process unprivileged. (Reported by owner 02DEC2026.) |
| **BUG-1** | Bug (high) | SHARE-LOOT SMB **self-mount is fragile for real Windows/AD shares**: creds *are* passed via a `0600` cred file (`_write_cred`, username/password/domain — correct, measured), but the opts (`mount_reader.py:268`, measured) **hardcode `vers=3.0`**, set **no explicit `sec=ntlmssp`**, fall back to **`guest` whenever `cfg.password` is empty** (so NT-hash auth silently becomes an unauthenticated mount), and offer **no operator `-o` passthrough**. Net: SMB mount often fails on domain shares. Fix: harden the simple-password self-mount (explicit `sec=ntlmssp`, configurable dialect, no silent-guest when a hash is present) **and** make operator-mount + `--share-local-path` the documented guaranteed route. (Reported by owner 02DEC2026.) |
| **GAP-1** | Gap | No `run` technique dispatches aranum privesc-enum over SSH/WinRM. `grep --local/local-enum/privesc dispatch` over `validation/` = empty (measured). aranum *has* the scripts (`standalones/{linux,windows}/`, measured); only `aranum run -i <nmap>` (network enum) is shimmed (`orchestrator.py:52`, measured). No SSH executor exists; the two "ssh" hits are loot regexes (`loot_rules.py`, `_reveal_common.py`, measured). |
| **GAP-2** | Gap | SHARE-LOOT `mount` mode **always** self-mounts (`mount_reader.py` `tempfile.mkdtemp(prefix="sl-mnt-")` → `_do_mount` → guaranteed `_umount`+`rmdir`, measured). No `--share-local-path`/local-path input exists (measured). The already-mounted-share half of the owner's BUG-0 remedy. |
| **FEAT-3** | Design item | The escalate+pivot recursion loop (owner chose "enumerate now, **design** pivot"). Deliverable = ADR, **no code this effort.** |
| PRE-A | Pre-existing (noted, not adopted) | NFS SHARE-LOOT misclassifies a privilege limit as `unreachable` (claude-mem #66291). The privilege-vs-mount-failure classification is *touched* by BUG-0's fail-closed path (so the sudo-denied case is classified honestly); the NFS-reader-specific misclassification remains a separate 7.6.1 patch. |

## Phase 2 — Triage

| ID | Relevance | Complexity | Tier | Lane |
|----|-----------|-----------|------|------|
| BUG-0 | 5 (mount-mode is unusable for normal operators) | 3 (sudo-wrap mount/umount, uid/gid opts, fail-closed classification) | T2 | **now → Sprint 2** |
| GAP-1 | 5 (new capability the owner asked for) | 4 (new remote-exec surface, SSH transport, marker parser, gating) | T2 | **now → Sprint 1** |
| GAP-2 | 4 | 2 (reuse existing contained-walk; skip lifecycle) | T3 | **now → Sprint 2** |
| FEAT-3 | 3 | — (design only) | T2 | **now → Sprint 3 (ADR)** |
| PRE-A | — | — | — | out-of-scope (document) |

**BUG-0 + GAP-2 share the SHARE-LOOT subsystem** (`mount_reader.py`, `share_loot.py`,
`cli.py`, `config.py`) → **one sprint, one branch** (avoids a self-conflict between two
branches touching the same files).

**Declared out-of-scope (repeat in every delegated prompt):** no exploitation/escalation
in Sprint 1 (enumeration/identification only); tool-hardening & compliance-control
findings are not bugs; deliberate bounds/constants are features; the NFS classification
bug (PRE-A) is a separate patch; **no aranum-repo change is in scope** (shim consumes
aranum as-is).

## Phase 3 — Sprint map

- **Sprint 1 — `LOCAL-PRIVESC` enumeration executor.** Branch `feat/local-privesc-enum`
  from `7db3a3d`. **Disjoint file set** from Sprint 2 (new executor + `__init__`/`inputs`/
  `findings` registration + its own CLI arg-group + tests) → runs in parallel. Exit:
  `run LOCAL-PRIVESC --target <host>` dispatches aranum enum over the right transport,
  parses vectors, emits a secret-free receipt; `tests/unit/` green.
- **Sprint 2 — SHARE-LOOT mount usability (BUG-0 + GAP-2).** Branch
  `feat/share-loot-mount-usability` from `7db3a3d`. Two parts: (0) `sudo -n` mount/umount
  so a venv operator never runs the whole process as root; (2) `--share-local-path` to
  crawl an already-mounted path. Exit: non-root operator can mount-and-crawl via sudo
  **and** crawl a pre-mounted path, both with full containment; `tests/unit/` green.
- **Sprint 3 — ADR only.** `docs/adr/ADR-004-privesc-escalate-pivot-loop-02DEC2026.md`.
  No code. Exit: design doc merged.

**Parallel-safe:** Sprint 1 and Sprint 2 touch disjoint files, with one tiny shared point
— each adds its own arg-group in `cli.py`. Both subagents append their group at the
documented SHARE-LOOT/technique-group insertion points; whichever PR merges second gets a
quick rebase if `cli.py` collides. Merge order: Sprint 1 ↔ Sprint 2 (either first; rebase
the second) → Sprint 3 → **then** single v7.7.0 release (version bump is release-time,
*not* in a feature PR, so the feature PRs never collide on `_version.py`).

## Phase 4 — Research (cited)

- **Executor contract** (`executors/base.py`, `executors/__init__.py`, measured):
  register in `_FULL` + import; class attrs `technique/technique_class/terminal_kind/
  recovers_credentials/mutating/destructive/verified_recipe/pre/eff/recipe_ref`;
  methods `param_specs/steps_preview/target_identity/revealed_secrets/execute`.
  **Template = `onhost_search.py`** (remote exec via `nxc`, base64 payload, nonce-framed
  parse, `proof.build_terminal_fact`, authorizer + destructive_confirmer gates,
  bounded). Copy its shape.
- **Transport** (measured): `nxc ssh <h> -u <u> -p <pw> -x '<cmd>'` and `nxc winrm … -X`
  both exist; `nxc ssh` has `-x COMMAND`, `--no-output`, sudo-retry. **No new dependency.**
  Base64-ship the script (`… -x 'echo <b64>|base64 -d|bash'`) to dodge quoting, exactly
  as `onhost_search` does for PowerShell.
- **aranum enum** (measured): human output, consistent markers — `[+] WRITABLE:`,
  `[+] …`, `MARKER: <path> — <why>`, `== <section> ==`; color auto-off when not a tty
  (`[ -t 1 ]`). Windows master `Invoke-PrivEscEnum.ps1`; Linux discrete `.sh` checks
  (`sudo-enum.sh`, `suid-gtfobins.sh`, `writable-files.sh`, `cron-enum.sh`,
  `capabilities-enum.sh`, `host-posture.sh`, …). `network/finding-kb.json` holds check
  KB. No `--json` mode.
- **Finding surfacing** (`findings.py`, measured): `TechniqueSignal(name, category,
  verified, extractor, line_regex=…)` surfaces a technique in discover. `terminal_kind`
  is a free string fed to `proof.build_terminal_fact`.
- **SHARE-LOOT** (`mount_reader.py`, measured): `MountReader(cfg, host, protocol,
  discovery, runner)` with `_do_mount/_umount/close`; containment is `_ContainedDir`
  (fd-anchored, `RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV`-equivalent, mnt_id-pinned,
  fail-closed); `_is_mounted(mp)` reads `/proc/self/mountinfo`. Crawl engine
  (`_Crawler`/`loot_rules`) is transport-agnostic.

## Phase 5 — Design

### Sprint 1 — `LOCAL-PRIVESC` (enumeration)

**Executor** `executors/local_privesc.py`, class attrs:
`technique="LOCAL-PRIVESC"`, `technique_class="local_privesc"`,
`terminal_kind="privesc_vectors_enumerated"` (new), `recovers_credentials=False`,
`mutating=False`, `destructive=True` (remote code exec, read-only intent),
`verified_recipe=False` (recipe-known, not yet lab-pinned), `pre={S0_USER_CREDS}`,
`eff=pre` (identification doesn't change capability state), `recipe_ref="aranum
privesc-enum over nxc ssh/winrm -> marker parse -> vector findings"`.

**Decision D1 — output ingestion (MATERIAL, open).**
- **Method A (chosen): marker-parse aranum's existing human output.** A tested grammar
  (`[+] `, `[!] `, `MARKER: `, `WRITABLE:`, `== section ==`) → one **vector finding** per
  hit `{check, section, evidence_line(scrubbed), host, os}`. No aranum change; ships
  inside purplesploit; parser is unit-testable against captured fixtures.
- **Method B (not taken): add NDJSON emit to aranum.** Robust/reusable but cross-repo
  (violates the declared out-of-scope) and widens blast radius. **Flip condition:** if
  marker-parse proves lossy on real targets, open a follow-up to add `ARANUM_EMIT=ndjson`
  to the standalones and switch the shim to it.

**Decision D2 — which scripts run (MATERIAL, open).**
- **Method A (chosen): a curated allowlist** per OS (Linux: `sudo-enum`, `suid-gtfobins`,
  `writable-files`, `cron-enum`, `capabilities-enum`, `host-posture`; Windows:
  `Invoke-PrivEscEnum.ps1`), each with its own per-script timeout, bounded total deadline,
  and a max-output cap (mirror `onhost_search`'s byte/entry caps). Scripts are **read from
  the aranum standalones dir** (new `--aranum-root`, default = parent of `--aranum-bin`),
  base64-shipped. Missing dir → `inconclusive:aranum_standalones_unavailable` (fail
  closed, never a false success).
- **Method B (not taken): ship the entire standalone tree / run `Invoke-PrivEscEnum` +
  `linenum-fast` wholesale.** Unbounded output, argv-length risk. Flip: if the curated
  set misses high-signal vectors operators want.

**Decision D3 — transport selection.** `--privesc-os {auto,linux,windows}` (default
`auto`: try `nxc ssh` reachability, else `winrm`). Windows → `nxc winrm -X`; Linux →
`nxc ssh -x`. Target hosts from `--target` (repeatable) or discovered hosts;
`inputs.TARGET_PARAM["LOCAL-PRIVESC"]="hosts"`.

**Gating:** `authorizer.authorize("local_privesc_enum", …)`; then
`destructive_confirmer.confirm("local_privesc_enum", …)` (remote exec is gated exactly
like `onhost_search`). Fail-closed on denial → incomplete receipt.

**Receipt:** `proof.build_terminal_fact("privesc_vectors_enumerated", ok=<any vector or
clean completion>, predicate=…, proof_token=…, extra={hosts, checks_run, vectors_found,
partial})`. Evidence lines are **scrubbed through the existing `SecretReveal`/loot path**
— a password/hash in a hit line is a reveal, never in the receipt.

**Discover surfacing:** add `TechniqueSignal("LOCAL-PRIVESC","host",False,_extract_host,
line_regex=…)` keyed on a reachable-SSH/WinRM host marker (verified=False). Primary use
is operator-invoked `run LOCAL-PRIVESC --target`.

**CLI:** import + register in `executors/__init__._FULL`; `inputs.py` TARGET_PARAM entry;
new arg-group "LOCAL-PRIVESC" in `cli.py` (`--privesc-os`, `--aranum-root`,
`--privesc-deadline`, `--privesc-max-bytes`); config fields in `config.py`.

**Test plan (7):**
- (a) regression: full `tests/unit/` manifest vs base.
- (b) new behavior: `test_local_privesc.py` — parser turns a **captured aranum stdout
  fixture** (real `[+]`/`MARKER:` lines) into the exact expected vector list; a
  secret-bearing hit line → reveal, **asserted absent from the receipt JSON**; missing
  aranum root → `inconclusive`, not pass; gate-denied → incomplete receipt.
- (c) gate RED: the secret-leak assertion is a new gate — prove RED by a mutation that
  puts a secret into the receipt (wrong-but-present), confirm the test fails, restore.
- **Baselines** captured at `7db3a3d` before first edit: `tests/unit/` per-test manifest;
  benefit = "LOCAL-PRIVESC techniques runnable: 0 → 1" (capability, binary).

### Sprint 2 — SHARE-LOOT mount usability (BUG-0 sudo-mount + GAP-2 local-path)

#### Part 0 — BUG-0: elevate only the mount/umount syscall via `sudo -n`

**Change (in `mount_reader.py`):** a `_priv_wrap(argv) -> list[str]` helper used by both
`_mount_argv` (its returned mount argv) and `_umount`. It prepends `["sudo", "-n"]` unless
the process is already root or the operator disabled it:
- `share_mount_sudo` (new config; CLI `--share-mount-sudo {auto,always,never}`, default
  `auto`). `auto` → wrap iff `os.geteuid() != 0`; `always` → always wrap; `never` → never
  wrap (for a genuinely root-run process or an operator who refuses sudo).
- **CIFS readability:** when wrapping (root performs the mount but the crawl runs as the
  invoking user), add `uid=<euid>,gid=<egid>,forceuid,forcegid` to the CIFS opts so the
  mounted tree is readable by the unprivileged crawl process. NFS: ownership is
  server-side; document that `ro` crawl reads what the export grants (no uid remap).
- **Creds unchanged & safe:** the `0600` cred file is created by the operator; `sudo
  mount.cifs` runs as root and can read it; still unlinked right after the mount. `sudo
  -n` is **non-interactive** — it never prompts and no password is ever passed to sudo
  (only the SMB cred file). Mount stays `ro,nosuid,nodev,noexec`.

**Decision D5 — sudo gating.** Chosen: `auto` (wrap when non-root) with explicit
`always`/`never`. Alternative (always wrap): rejected — a real root run doesn't need
sudo and may not have it; `auto` does the right thing with zero operator config. Flip: if
`sudo` as root misbehaves in some env, operators already have `never`.

**Decision D6 — fail-closed classification.** `_do_mount` must distinguish three outcomes
from the mount attempt, never a false success:
- `sudo -n` rejected (needs password / not permitted) or `sudo` absent →
  `inconclusive:mount_privilege_unavailable` (NOT `unreachable`, NOT success) with an
  operator hint ("grant NOPASSWD mount.cifs/mount.nfs/umount, or use --share-local-path").
- mount ran but share not mounted (`_is_mounted` false) → that share `unreachable`
  (existing behavior).
- mounted → crawl. This directly improves the privilege-vs-reachability classification for
  the sudo path (narrow slice of PRE-A; the NFS-reader case stays a separate patch).
  Detection keys off `sudo` exit code + stderr markers ("a password is required",
  "sudo: a terminal is required", "command not found") via the existing runner result.

#### Part 2 — GAP-2: `--share-local-path` (already-mounted crawl)

**Change:** config `share_local_path: Optional[Path]`; CLI `--share-local-path`. In
`share_loot.py`: when set, **short-circuit network discovery** (the crawl target is the
one local tree) and use a **`LocalMountReader`** (new in `mount_reader.py`) that:
- validates the path is absolute, exists, and `_is_mounted(path)` → else
  `inconclusive:not_a_mountpoint` (fail closed);
- runs the **same `_ContainedDir`** walk (mnt_id-pinned, symlink/`..`/xdev-contained) —
  **no security regression**;
- `close()` is a **no-op** (operator owns the mount; never `umount`/`rmdir` a mount it
  didn't create).

**Decision D4 — subclass vs flag on MountReader.** Chosen: small **`LocalMountReader`
subclass** overriding `__init__` (take `local_path`, skip mkdtemp/mount) and `close`
(no-op), reusing `_ContainedDir`/crawl unchanged. Alternative (a `local_path` branch
inside `MountReader`): rejected — muddies the self-mount lifecycle invariants an
adversarial review already validated.

**Receipt (both parts):** identical shape to mount-mode; `per_share` has one synthetic
entry for a local-path crawl; path still opaque (`loc:<rand>`), never raw in the receipt.

**Test plan (7):**
- (a) regression: full `tests/unit/` manifest vs base.
- (b) new behavior:
  - BUG-0: `_priv_wrap` prepends `sudo -n` when `geteuid()!=0` (monkeypatched), not when
    `==0`; `--share-mount-sudo never` never prepends, `always` always does; CIFS opts
    carry `uid=/gid=`; a sudo-denied `_do_mount` (overridable runner seam, no real mount)
    → `inconclusive:mount_privilege_unavailable` — **asserted not `unreachable`, not pass**.
  - GAP-2: `test_share_loot_local_path.py` — crawl a **tmp mountpoint** (bind-mount a dir,
    else skip-if-unavailable → `inconclusive`, never pass) with a planted file; assert the
    file is inventoried, `close()` left the mount **still mounted**, a symlink escaping the
    tree is refused.
- (c) gates RED (two new gates):
  - "sudo-denied → inconclusive (not success/unreachable)": mutation = treat sudo denial as
    success/unreachable → confirm the test fails, restore.
  - "not-a-mountpoint → inconclusive": point at a plain dir → `inconclusive`; mutation =
    allow non-mountpoint → confirm the test catches the containment escape, restore.
- **Baselines** at `7db3a3d`: manifest; benefit = "mount-mode usable by a non-root venv
  operator: no → yes (sudo path **or** pre-mounted path)" (binary).

### Sprint 3 — ADR (design only)

`docs/adr/ADR-004-privesc-escalate-pivot-loop-02DEC2026.md`: motivation, how it extends
LOCAL-PRIVESC (enum → attempt → cred harvest → pivot), the **mutating/destructive gating
+ rollback** it would need, reuse of the autopwn/chain engine, risks, and why it's
deferred. No code.

## Phase 6–8 (per sprint) — execution via subagents

Two execution subagents — **A** = Sprint 1 (`feat/local-privesc-enum`), **B** = Sprint 2
(`feat/share-loot-mount-usability`, BUG-0 + GAP-2) — each: implement to the plan section →
`tests/unit/` gate (read raw output) → conventional commits on the branch → open **draft**
PR. **No version bump, no release, no merge.** (Base manifest already captured once at
`7db3a3d`; both branch from it.) Orchestrator (me) then: independent diff review (codex),
verify Phase-7 obligations from **raw** output, merge both (either order; rebase the
second if `cli.py` collides), verify `origin/main` advanced **before** any branch delete,
delete branches, then cut **v7.7.0** (bump `_version.py` + the version-pin test literal →
full gate → tag → `python -m build` + `twine check` → `gh release`), write the ADR, and
run git-cleanup.

---

## Phase 5 — Peer review round 1 (Daybreak Blue, xhigh, read-only) — ALL ACCEPTED

Reviewed the pre-BUG-0/1 plan; findings bind the **technique/run-logic stream**. BUG-0/1
(sudo + SMB mount hardening) get a focused round-2 review before merge.

| # | Sev | Finding | Disposition (binding on implementation) |
|---|-----|---------|------------------------------------------|
| 1 | **BLOCKER** | `privesc_vectors_enumerated` is not in `proof.py` `TERMINAL_KINDS` (closed set that **mirrors `adlab.proof_adapters.TERMINAL_KINDS`**; unknown kind → `terminal_fact_absent`). | Locate `adlab.proof_adapters` / `score_proof`. If editable in this tree: add the kind to **both** + the scorer. If external/unavailable: **STOP and report to orchestrator** — do NOT reuse a semantically-wrong kind. Tests assert a non-null fact, correct kind+token, `complete=True` before the secret-absence assertion. |
| 2 | HIGH | `Invoke-PrivEscEnum.ps1` is **not read-only** (writes/deletes probe files in writable PATH dirs; `Get-UnquotedServices.ps1` writes too). `mutating=False` would be a lie. | Ship only an **audited read-only subset** of aranum checks (Win + Linux); add a test that greps each shipped script for write ops. Keep `mutating=False` true. |
| 3 | HIGH | Generic `[+]` marker parse is not isolated/fail-closed — nxc emits its own `[+]` auth lines (may contain the password). | **Nonce-frame every record** like `onhost_search`: remote wrapper emits `NONCE|script|rc|base64(output)` per script; local side accepts only framed records, decodes, then parses markers from the **decoded aranum output**. Missing per-script record / bad frame / timeout / truncation → `complete=False`; a lone hit never makes an incomplete run pass. |
| 4 | HIGH | `SecretReveal`/`proof.scrub()` do **not** sanitize evidence text (scrub is shallow key-filter); Windows checks emit real `DefaultPassword` values in hit lines. | **Never serialize raw/"scrubbed" evidence lines.** Receipt public content = fixed check IDs + section + counts + opaque vector IDs only. Raw lines stay under a private artifact key; secrets → `_reveal`. RED test injects under a non-secret key (`evidence_line`), not `password` (which scrub removes vacuously). |
| 5 | HIGH | Output cap unenforceable via `SubprocessRunner` (captures all stdout first); local nxc kill ≠ remote stop. | **Remote-side bounds:** wrapper runs each script under `timeout <deadline>` + `head -c <max>` with a `truncated` flag; overall remote deadline. Local timeout is a backstop; remote deadline hit → `complete=False`. |
| 6 | HIGH | Default aranum-root derivation broken: `--aranum-bin` default is bare `aranum`, `.parent` = `.`. | Resolve via `shutil.which()` → `realpath()` → validate `<root>/standalones`; cover bare-name, symlink, explicit-root, missing-root → else `inconclusive:aranum_standalones_unavailable`. |
| 7 | HIGH | `LocalMountReader.close()` can't be a no-op — `_ContainedDir` owns raw dir FDs released only by its `close()`; leak keeps the operator mount busy. | **Ownership-aware close:** close/aggregate `_ContainedDir`, but **never** `_umount`/`rmdir`/discovery-teardown. Add unprivileged unit test with a fake contained reader + a runner that **fails if `umount` is called**. |
| 8 | HIGH | `_is_mounted(path)` then `_ContainedDir(path)` is **TOCTOU** — root open follows symlinks; path can stop being a mountpoint between check and open → crawl underlying/local tree. | Open root `O_NOFOLLOW`, pin `mnt_id`, validate the **open FD** against `/proc/self/mountinfo` before crawling. Harden `_ContainedDir` root open generally. Return typed `inconclusive:not_a_mountpoint`, not the generic `unreachable`. |
| 9 | MED | `eff=pre` falsely advertises enum produces `S0_USER_CREDS`; and `TechniqueSignal` affects findings-file mapping, **not** `discover` (which synthesizes every executor + needs `PROBE_REGISTRY`). | `eff=frozenset()`. Add a **non-destructive SSH/WinRM reachability probe** to `PROBE_REGISTRY` so `discover` reports applicability (not "no probe registered"); LOCAL-PRIVESC is otherwise operator-invoked (`--target`). |

## Work-stream ownership (orchestrated; 02DEC2026)

Three owners + orchestrator (me). **Disjoint file sets → no git conflicts.**

- **Stream T — technique/run logic.** Owns `validation/executors/*`, `validation/cli.py`,
  `config.py`, `inputs.py`, `findings.py`, `proof.py`, `probes.py`, `orchestrator.py`,
  engine tests. Delivers Sprint 1 (LOCAL-PRIVESC) + Sprint 2 (BUG-0/1 + GAP-2) per plan +
  the 9 findings.
- **Stream D — dashboard/web.** Owns `services/validation_api.py`, `validation_jobs.py`,
  `validation_ui.py`, `web/static/validation.html`, `web/static/js/validation.js`,
  `api/server.py` (portal mount), web/portal tests. Surfaces every new technique/param
  (LOCAL-PRIVESC, `--share-mount-sudo`, `--share-local-path`, `--share-mount-opts`) in the
  dashboard; consumes Stream T's `param_specs` via the API. Does **not** edit engine files.
- **Stream Q — bug hunter / QA.** Owns no source; drives TUI + web + CLI, runs the suite,
  reports bugs (repro + `file:line`) to orchestrator, who routes them to T or D.
- **Orchestrator (me).** Routes work + bugs, resolves cross-stream contract decisions
  (e.g. finding #1), runs independent diff reviews, owns **all merges + the single v7.7.0
  release** (verify `origin/main` advanced before any branch delete), writes ADR-004.
