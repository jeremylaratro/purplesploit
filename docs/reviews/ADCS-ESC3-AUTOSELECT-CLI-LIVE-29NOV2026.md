# ESC3 automatic selection through the operator CLI — 29 Nov 2026

## Operator path

`purplesploit-validate autopwn --execute` now pairs an observed ESC3 Enrollment
Agent template with a published on-behalf-of template on the same CA. The
second template must require one authorized signature, allow client
authentication, have enrollment rights, and issue without manager approval.
The selected CA, both templates, and a BloodHound-confirmed DA account are
bound to the executor. No CA, template, or impersonation selector is required
from the operator. An optional `--prefer-technique ADCS-ESC3` changes candidate
order without bypassing the scope fence, confirmation gates, runtime proof, or
rollback checks.

In the owned lab, a low-privilege operator CLI run used `--bloodhound-rescan`,
an explicit DC/CA host and domain fence, the normal `--execute --yes
--allow-destructive --dangerous` gates, `--prefer-technique ADCS-ESC3`, and a
two-hop budget. The engine selected `ESC3-CRA` as the agent template and
`ESC3` as the on-behalf-of template from current Certipy observations. The
executed path was `ADCS-ESC3 → DCSYNC`; the report says `goal_reached: true`.
The gained identity was rescanned before DCSYNC. The ESC3 receipt records two
certificate requests, PKINIT, ticket-backed access, and verified destruction
of issued key material.

The independent harness scored the two receipts `proved: 2`, `not_proved: 0`,
`inconclusive: 0`, with recall and precision 1.0. The original CLI receipts
were left unchanged. Scoring copies add only the harness's reviewed host IDs
(`srv03` for the CA and `dc03` for the DC), since the CLI receipts use DNS and
IP targets and the truth facet keys hosts by ID. The initial score without
aliases returned `target_not_vulnerable` for both; that was an identity mapping
failure, not an execution failure.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-esc3-autoselect-20261129/`.

| Artifact | SHA-256 |
| --- | --- |
| Original `report.json` | `e2f70752fa38e64bc61a227e2a5aa04d1ad4eec6f243b32438905118514c553e` |
| Original ESC3 receipt | `0b9790cdb79cde0f77891841424b8600b6fa9aa9ff64bb4bd7eefd094869c7aa` |
| Original DCSYNC receipt | `e38673f787c3d0817ba88f46df68a781621ca1f432ae9dbbc4142a7def1cedd0` |
| Scored `score.json` | `aae60d8171b7aa3c4c503fc5b74ad334eb67274a050bb36f4d77a855d2db2293` |
| Append-only audit | `a6d1989e8bf070edbd51a7b7745b5236b1feee2a6a4e256d6bbd75d8c6f42900` |

The private credential store was cleared to zero entries. No `.key`, `.pfx`,
or `.ccache` file remained; seven public evidence files matched zero known lab
passwords. The CA issuance records remain a revocation follow-up. This proves
one selector-free two-hop ESC3 route. It does not establish that arbitrary
techniques compose or that every ADCS variant works in every environment.

The first-stage Certipy `req` command also establishes the exact mind-map item
`adcs/2/7`; the second on-behalf-of command was already mapped as `adcs/2/8`.
The operator invocation is documented in `docs/ADCS-ESC3-OPERATOR.md`.
After this exact claim, the item ledger reads 34 implemented, 8 partial, and
32 unmapped ADCS rows out of 74. The full index reads 51 implemented, 13
partial, and 643 unmapped items out of 707.
