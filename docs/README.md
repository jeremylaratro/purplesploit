# purplesploit docs index

One tool, three entry points: `purplesploit-cli`, `purplesploit-tui`,
`purplesploit-web` (the older entrypoints remain as deprecated aliases).

## Start here — the validate command surface

`purplesploit-validate --help` groups every command by goal. Reach for:

| Goal | Command | Operator guide |
|---|---|---|
| Read-only recon — choose viable techniques | `discover` | [DISCOVER-OPERATOR.md](DISCOVER-OPERATOR.md) |
| Prove one known technique | `run` | [RUN-OPERATOR.md](RUN-OPERATOR.md) |
| Plan / execute a multi-hop path | `autopwn` | [AUTOPWN-OPERATOR.md](AUTOPWN-OPERATOR.md) |
| Bind known targets into a path | `chain` | *(see `chain --help`)* |
| Legacy aranum-then-validate | `pipeline` | *(see `pipeline --help`)* |
| Credential store | `creds` | *(see `creds --help`)* |

Every command's `--help` carries `WHEN TO USE`, `REQUIRED`, `OPTIONAL`,
`EXAMPLE`, `EXPECTED OUTPUT`, and `COMMON FOLLOW-UPS`; `--help-all` adds the
advanced flag groups. For a single technique: `run --list` catalogs all
techniques, and `run TECHNIQUE --explain` prints its `--target` meaning, every
`--param KEY=VALUE` key, and a link to the technique's own operator guide when
one exists.

## Shared capability registry (CLI/TUI/web parity)

`purplesploit-cli registry list|explain|run` drives the shared capability
registry through one execution broker — see
[REGISTRY-OPERATOR.md](REGISTRY-OPERATOR.md).

## Integration backends

| Integration | Guide |
|---|---|
| Shared capability registry (CLI `registry` group) | [REGISTRY-OPERATOR.md](REGISTRY-OPERATOR.md) |
| Fleet privilege-escalation enum (ssh/winrm, many hosts) | [FLEET-PRIVESC-OPERATOR.md](FLEET-PRIVESC-OPERATOR.md) |
| Secrets scanning (mounted shares + ssh/winrm) | [SECRETS-SCAN-OPERATOR.md](SECRETS-SCAN-OPERATOR.md) |
| MANSPIDER SMB content spidering | [MANSPIDER-OPERATOR.md](MANSPIDER-OPERATOR.md) |
| aranum recursive enumeration | [ARANUM-ENUM-OPERATOR.md](ARANUM-ENUM-OPERATOR.md) |

## Per-technique operator guides

The `ADCS-*`, `ESC*`, and other per-technique `*-OPERATOR.md` files in this
directory are the long-form companions to `run TECHNIQUE --explain`. Run that
command for a technique and it links its guide if one is present.

## UX / design records

- [ux/VALIDATE-SURFACE-UX-REVIEW-03DEC2026.md](ux/VALIDATE-SURFACE-UX-REVIEW-03DEC2026.md)
  — critical ease-of-use review of the validate command surface.
- [ux/VALIDATE-SURFACE-UX-CLOSURE-03DEC2026.md](ux/VALIDATE-SURFACE-UX-CLOSURE-03DEC2026.md)
  — how each review finding was resolved, with evidence, plus other UX
  improvements and remaining enhancement ideas.

Plans, ADRs, and research write-ups live under `docs/plans/`, `docs/adr/`, and
`docs/research/`.
