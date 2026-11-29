# ESC2 automatic-selection and NFS chain proof — 29 Nov 2026

The installed `purplesploit-validate autopwn --execute` command selected a
published ESC2 template and issuing CA from Certipy output, chose a
graph-confirmed DA account, completed certificate request/PKINIT/ticket-backed
access, verified local key cleanup, and reached DA through DCSYNC. No
technique-specific CA, template, or impersonation selector was supplied.

A second operator CLI run began with no credentials. A temporary `.env` file
in the owned NFS export supplied a real low-privilege lab credential. The
engine recovered it through SHARE-LOOT, freshly collected BloodHound,
selected ESC2, used the gained identity, and completed DCSYNC. The append-only
audit's final record says `goal_reached: true`, and the three positive
terminal receipts are `SHARE-LOOT → ADCS-ESC2 → DCSYNC`. The independent
harness scored the ESC2 and DCSYNC receipts `proved: 2`, `not_proved: 0`,
`inconclusive: 0`, recall and precision 1.0. The synthetic NFS fixture has
no GOAD proof-truth facet, so its receipt was inspected directly and excluded
from that score.

The NFS fixture was removed after execution. The private loot store was
removed, the credential store was cleared, and no `.key`, `.pfx`, or `.ccache`
file remained. Five public evidence files matched zero known lab passwords.
The issued CA record remains a revocation follow-up. The stock CA needed no
temporary rights fixture for ESC2.

Two-hop evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-esc2-autoselect-20261129/`.

Three-hop evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-nfs-esc2-autoselect-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| Two-hop `report.json` | `493d39182220b5337b329b327cc5e838050dba35385fbcd8e175e68e31afc44e` |
| Two-hop `score.json` | `87259a4fa87382fd932a40e95363e79a67fb9e48c63edf43b190ef91777f9123` |
| Three-hop append-only audit | `647a04581f6f68b3d1b44e3de184d0b0db75a815b355ec2584f9ca6280e83e39` |
| Three-hop `score.json` | `87259a4fa87382fd932a40e95363e79a67fb9e48c63edf43b190ef91777f9123` |

The three-hop CLI JSON was printed and parsed by the host driver but its
optional host-side copy failed because the container owned the evidence
directory. The engine's append-only audit and three receipts were saved and
verified; the audit carries the final goal status. This proof establishes one
interchangeable middle hop in the owned lab, not arbitrary composition across
all techniques or environments.
