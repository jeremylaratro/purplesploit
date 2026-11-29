# ESC7 officer automatic-selection proof — 29 Nov 2026

The installed operator `purplesploit-validate autopwn --execute` command
received the low-privilege credential, DC IP, explicit host/domain fence,
BloodHound rescan, and an optional technique ordering preference. It received
no technique-specific CA, template, impersonation, or proof-host selector.
The engine observed the CA's direct ManageCA grant and published `SubCA`
template, selected a graph-confirmed DA principal, executed
`ADCS-ESC7-OFFICER`, verified key and officer-role cleanup, rescanned under the
gained identity, then completed DCSYNC. The report says `goal_reached: true`.

The stock CA had no low-privilege ManageCA or officer role. A temporary
ManageCA-only fixture enabled this proof. After the run, the manager grant was
removed, and a fresh CA ACL read showed both direct roles absent. The private
credential store was cleared. No `.key`, `.pfx`, or `.ccache` remained. Five
public evidence files matched zero known lab passwords. The CA issuance
record still needs a revocation decision.

The independent harness scored the two receipts `proved: 2`, `not_proved: 0`,
`inconclusive: 0`, with selected-receipt recall and precision of 1.0.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-esc7-officer-autoselect-r2-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| `report.json` | `8e656358340a1e7680593f5a4dc3090d95813774b209c9f5937adf4854a41d40` |
| `score.json` | `82dc10d648d9219679377901eedfb44bb7552ac5737f08f7d295a48157059690` |

The first live run found a collector interoperability issue: this
BloodHound.py version requires an FQDN for `-dc`, while the normal CLI accepts
a DC IP. The engine now reads the fenced DC's LDAP banner and uses a derived
FQDN only when its domain matches and the hostname remains in scope. The
initial run made no ADCS attempt, and its temporary CA fixture was removed.

This is one selector-free, two-hop route in the owned lab. It does not prove
all ADCS variants, all environments, or arbitrary multi-technique composition.
