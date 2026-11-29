# PLAN-003 selector-free GOAD DA proof — 29 Nov 2026

Autopwn reached `S_DA` in the owned GOAD lab without technique-specific
parameters or a preloaded BloodHound archive. Its production discovery found a
staged NFS `.env` credential, freshly collected BloodHound under that identity,
read the ESC1 template and issuing CA from Certipy, selected a graph-confirmed
Domain Admin account after a live account-status read, and followed the gained
identity to DCSYNC. The exact executed path was `SHARE-LOOT` (NFS
`192.168.118.184`) → `ADCS-ESC1` (CA `braavos.essos.local`) → `DCSYNC`
(`192.168.56.12`). ESC1 key-material rollback was verified before the driver
advanced. The public report states `goal_reached: true` after three hops,
with two fresh BloodHound collections.

The independent ad-lab-harness scorer marked the ESC1 and DCSYNC receipts
`proved: 2`, `not_proved: 0`, `inconclusive: 0`. Its selected-receipt recall
and precision were 1.0. The transient NFS fixture and private credential/loot
stores were removed. A scan of public evidence found no known GOAD password.

The live path exposed two scheduling constraints. Certipy authentication of a
graph-listed DA account returned `KDC_ERR_CLIENT_REVOKED`; a read-only LDAP
query found its nonzero `lockoutTime`. The ESC1 projector now prefers DA users
with zero lockout time and retains uncertain/nonzero accounts as fallbacks.
Broad per-technique discovery under a freshly recovered DA account then caused
`STATUS_ACCOUNT_LOCKED_OUT` before DCSYNC. Autopwn now uses the freshly
authenticated graph's DA membership to dispatch the direct DCSYNC proof before
that broad sweep. DCSYNC still has to produce a real replication receipt to
establish the goal; graph membership alone is not the proof.

The run used an explicit five-host fence, `--dangerous` acceptance, a
three-hop limit, and a 900-second wall budget. The NFS credential was staged
from the owned GOAD configuration for this test, so this is not a claim that
the unmodified lab exposed that secret naturally. The CA's issued-certificate
database retains its issuance record; the executor's verified rollback covers
the bearer key material and its receipt carries a revocation follow-up advisory.
This proof covers this GOAD route, not every Orange Cyberdefense mind-map
technique or every possible composition.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-esc1-autoselect-r5-goad-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| `report.json` | `5496e8792ba3792348eedb8bdbdc7f8aba98eac39f4f54cbf130ec2ba4d4f648` |
| `score.json` | `477957eeafbba53817e61f26face0f830e5645f47beb07b5797d44bef67fcd0a` |

Validation: 1,649 validation tests, Ruff, and `git diff --check` passed.
