# purplesploit goal-completion evidence — 08DEC2026

Durable, checkable evidence that the six-item unification goal is complete. Each
item lists the shipping artifact, the release it landed in, and a command that
verifies it against the current tree (run from the repo root unless noted; the CLI
checks use the project venv, e.g. `python/.venv/bin/python -m purplesploit.cli …`).

Current state: **v8.2.0** on `main`; tags `v8.0.0 … v8.2.0`.

---

## Item 1 — MANSPIDER integration for network-share crawling

Shipped v8.0.0 (adapter) / v8.1.4 (live end-to-end verification record).

- Arm's-length subprocess adapter — **never imports** the AGPL package:
  `python/purplesploit/registry/adapters/_secrets_scan_manspider.py`
  (invokes `argv = ["manspider", host, …]`); optional extra `manspider = ["man-spider"]`
  in `python/pyproject.toml`; guide `docs/MANSPIDER-OPERATOR.md`.
- **Verified live** (08DEC2026): real `manspider` crawled a real SMB share, looted 5
  files, the content scanner reported 3 findings (`aws_access_key_id`,
  `password_assignment`, `dotenv`), status `complete`, secret-free public envelope.
  See `docs/ux/VALIDATE-SURFACE-UX-CLOSURE-03DEC2026.md` Part I.
- Check: `grep -c 'import man_spider' python/purplesploit/registry/adapters/_secrets_scan_manspider.py` → `0`.

## Item 2 — Unify entries (web / cli / tui) on one backend

Shipped v8.2.0.

- Exactly three console scripts in `python/pyproject.toml [project.scripts]`
  (`purplesploit-web`, `purplesploit-cli`, `purplesploit-tui`); the seven deprecated
  aliases and the `_deprecated` shim were removed.
- One shared `build_full_registry()` factory over one `ExecutionBroker`, used by web,
  CLI, TUI, and the registry diagnostic CLI.
- **Verified live** (08DEC2026): web = cli = tui expose an identical capability set —
  487 registry capabilities and 64 validation techniques — with all four integrations
  (`aranum/{fleet-privesc,network-enum,privesc-enum}`, `validation/SECRETS-SCAN`) on
  every surface. Regression guard: `python/tests/unit/test_surface_parity.py`.
- Check: `python -m pytest python/tests/unit/test_surface_parity.py`.

## Item 3 — Detailed module explanations for the new integrations

Shipped v8.1.1 (discover/run) / v8.1.2 (autopwn rewrite, registry) / v8.1.3 (registry).

- `docs/DISCOVER-OPERATOR.md`, `docs/RUN-OPERATOR.md`, `docs/AUTOPWN-OPERATOR.md`,
  `docs/REGISTRY-OPERATOR.md` — each a 7-section guide (purpose, when-to-use, inputs,
  workflow, worked examples, output/proof, safety). ("auto-own" is the `autopwn`
  command; there is no separate command.)
- Plus integration guides: `FLEET-PRIVESC`, `SECRETS-SCAN`, `MANSPIDER`, `ARANUM-ENUM`.
- Check: `ls docs/{DISCOVER,RUN,AUTOPWN,REGISTRY}-OPERATOR.md`.

## Item 4 — Proposals output prints the run IDs

Shipped v8.1.1.

- `python/purplesploit/validation/render.py` `_render_discover` prints, per proposal,
  `technique on host [id <id>]` and the copyable `run … --proposal <id>` command.
- Check: `grep -n "\[id \|copy a command below" python/purplesploit/validation/render.py`.

## Item 5 — Critical review + expanded per-command help

Shipped v8.1.1 (review + closure) / v8.1.2 (post-fix ratings).

- `docs/ux/VALIDATE-SURFACE-UX-REVIEW-03DEC2026.md` (per-command ease-of-use review)
  and `docs/ux/VALIDATE-SURFACE-UX-CLOSURE-03DEC2026.md` (each finding → fix with
  `file:line` + post-fix per-command "good" ratings).
- Every validate command's `--help` carries the 5-section template
  (WHEN TO USE / REQUIRED / OPTIONAL / EXAMPLE / EXPECTED OUTPUT / COMMON FOLLOW-UPS);
  `run <TECHNIQUE> --explain` prints target meaning, every `--param` key, defaults,
  constraints, and the operator-guide link.
- Check: `python -m purplesploit.cli validate run --help` (5/5 sections);
  `python -m purplesploit.cli validate run KERBEROAST --explain`.

## Item 6 — Other UX / discoverability improvements

Shipped v8.1.1 (grouped root help, proposals fix) / v8.1.2 (CLI→guide pointers,
docs index) / v8.2.0 (insecure-by-default web + CORS disabled in insecure).

- Goal-grouped root `--help`; `run --list` catalog; `--help-all` folds advanced flags.
- `FULL GUIDE: docs/<CMD>-OPERATOR.md` pointers on discover/run/autopwn help.
- `docs/README.md` docs index grouping the command surface, integrations, and UX records.
- Web portal fixed (the reported 403): insecure-by-default regardless of a stray
  `PURPLESPLOIT_API_TOKEN`; insecure mode disables CORS (reflects any origin, answers
  preflight). Verified live in a headless browser (0 console errors, 0 failed requests).
- Check: `python -m purplesploit.cli validate discover --help | grep 'FULL GUIDE'`.

---

### Live-validation summary (08DEC2026)

- **Web**: headless Chromium against the running portal — "Connected · v8.2.0",
  Capabilities + Validation views render, `validation/SECRETS-SCAN` reachable, CORS
  reflects foreign origins, **0 console errors / 0 failed requests**.
- **TUI**: real pty — `registry list` shows all integrations + SECRETS-SCAN + modules;
  `run --list` shows the techniques.
- **CLI**: `registry list` / `run --list` return the same sets.

### Live execution extension (09DEC2026)

The former cloud-container boundary no longer applies to this checkout. The GOAD
lab and local Docker network were available and authorized. All 65 validation
capabilities were invoked through web, CLI, and TUI in the 06DEC continuation,
with successful proofs or truthful prerequisite-bound outcomes recorded in
`GOAD-LIVE-SURFACE-VERIFICATION-05DEC2026.md`.

The 09DEC continuation added live exhaustive local host audits over WinRM,
Impacket SMBExec, and SSH; mixed-transport fleet fallback; canonical
username/password target binding; durable cross-surface result ingestion; verbose
verification procedures; report generation in all five formats; and graph rebuild
after restart. Ligolo deployment was also executed over WinRM, SMBExec, and SSH and
its three capability forms were rechecked in the real browser.

Final catalog and gate: **487 exact capabilities on web = CLI = TUI**;
**8,528 passed, 1 expected skip, 0 failed**.
