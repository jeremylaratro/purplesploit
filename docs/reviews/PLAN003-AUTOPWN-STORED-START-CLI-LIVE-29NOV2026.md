# Stored-credential autopwn restart: owned lab CLI proof — 29 Nov 2026

The shipped `purplesploit validate autopwn --execute --as-cred` path resumed
from a private store entry selected by `principal@domain`. The credential was
seeded from the owned GOAD configuration for this bounded test; it was not
claimed to have been found organically. The CLI received no password argument.
After the ordinary scope and risk gates, the public audit recorded
`identity_entered` for `khal.drogo`. Production discovery selected `ADCS-ESC1`;
the public executed path reported `complete: true` and `rollback: verified`.
The engine then entered `daenerys.targaryen` and ran `DCSYNC`; its completed
terminal hop set `goal_reached: true`.

The run used the existing lab BloodHound archive, a three-host fence,
`--prefer-technique ADCS-ESC1`, a four-expansion limit, and a 900-second
budget. Fresh BloodHound collection was attempted for both identities and
returned `path_data_unavailable`; the loaded archive and production discovery
still projected the executable route. This proof establishes the stored-start
CLI handoff and subsequent identity pivot, not a successful fresh BloodHound
collection or general reachability of every ADCS route. The earlier four-hop
CLI proof separately covers `SHARE-LOOT → GENERIC-ALL → ADCS-ESC1 → DCSYNC`.

The private credential store was removed after the run; no temporary cache
directory remained. The public report, audit, and stderr were checked against
30 known lab passwords with zero matches. No independent harness score was
collected for this restart run.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-as-cred-resume-goad-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| `cli-report.json` | `1b32827061f53c8f525ef6cbbe356afa41360f68db9e6d439af9dc894d6748bf` |
| `autopwn-603ff35b45f4426cbc6a41fe8f8d7921.jsonl` | `7bcf6ae34b74f5bb8111e9c36aa6264208663fb0f3682b4224d60445640fe713` |

Verification of the implementation: 1,817 validation tests and all CI jobs
passed on PR #210 before merge to `main`.
