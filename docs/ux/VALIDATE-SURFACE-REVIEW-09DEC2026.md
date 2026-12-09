# Validate-surface + integration-guide review — 09DEC2026

In-session review of the operator command surface and the integration guides at
`main` (v8.3.1), performed by running each command and reading each guide in full
(not by inspecting counts or headers).

## Method
- Ran `--help` on the validate commands (`root`, `discover`, `run`, `autopwn`,
  `chain`, `pipeline`, `ioc`, `creds`, `adcs-*`) and read the output; confirmed each
  carries the expanded template (WHEN TO USE / REQUIRED / OPTIONAL / EXAMPLE /
  EXPECTED OUTPUT / COMMON FOLLOW-UPS) and that `run <TECHNIQUE> --explain` renders
  per-param detail.
- Read `DISCOVER`, `RUN`, `AUTOPWN`, `REGISTRY`, and `MANSPIDER` operator guides in
  full.
- Exercised the registry CLI: `registry list` (487 capabilities),
  `registry explain validation/SECRETS-SCAN`, `registry run … --help`.

## Findings
1. **DISCOVER / RUN / AUTOPWN / REGISTRY guides: good.** Detailed, accurate operator
   prose — purpose, when-to-use vs. siblings, per-flag inputs, workflow, worked
   examples, output/proof, and safety. AUTOPWN correctly documents the retention and
   `--proof-only` cleanup contracts and the `--goal` values; REGISTRY documents the
   three CLI subcommands.
2. **Per-command help: good.** Every validate command renders the full template and
   `run --list` / `run <T> --explain` expose the catalog and per-technique params.
3. **MANSPIDER guide: stale claims (FIXED this session).** The guide stated the CLI
   `registry list/explain/run` family was "not implemented in this checkout" and that
   the stock loader/TUI/web "do not expose" `validation/SECRETS-SCAN`. Both became
   false with the v8.2.0 shared-registry unification: the CLI subcommands work and
   dispatch SECRETS-SCAN, and the capability is exposed on every surface by default via
   `build_full_registry()`. Verified against the live CLI, then corrected the guide
   (accurate `--param`-based CLI example added; the enable-section rewritten).

## Outcome
No further command-surface defects found. The one documentation accuracy gap
(MANSPIDER stale CLI/exposure claims) is fixed in `docs/MANSPIDER-OPERATOR.md`.
