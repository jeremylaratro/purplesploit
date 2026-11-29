# Default per-identity path rescan through the operator CLI — 29 Nov 2026

The installed `purplesploit-validate autopwn --execute` command ran with a
low-privilege account, an explicit DC/CA host and domain fence, a two-hop
budget, and `--prefer-technique ADCS-ESC4`. It did **not** use
`--bloodhound-rescan` or any ESC4-specific CA, template, impersonation, or
proof-host selector. The CLI collected path data under the starting identity,
selected ESC4 from current CA/template observations, executed it, rescanned
under the gained identity, and executed DCSYNC. The report records
`goal_reached: true`.

The ESC4 receipt is complete with a positive certificate/access terminal fact
and verified rollback. Saved original and restored template JSON are equal.
The DCSYNC receipt is complete with a positive terminal fact. The independent
proof harness scored both receipts `proved: 2`, `not_proved: 0`,
`inconclusive: 0`. Scoring copies add only the reviewed host IDs; the original
receipts were not changed. The private credential store was cleared to zero
entries. No `.key`, `.pfx`, or `.ccache` file remained, and ten public files
matched zero known lab passwords. The CA issuance record may still require a
revocation decision.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-operator-default-rescan-20261129/`.

| Artifact | SHA-256 |
| --- | --- |
| Original `report.json` | `d61a1984daf3dd7fe90a29b2df97d834e8196ee72996c910370d1dc7dc494a3d` |
| Original ESC4 receipt | `c4cd8eaaa693f4183fc3cbd82ebee39a01ec737e834d0e38849ba4b9f6e541f0` |
| Original DCSYNC receipt | `e38673f787c3d0817ba88f46df68a781621ca1f432ae9dbbc4142a7def1cedd0` |
| Scored `score.json` | `13459ff3b927658b4e08567e47dbd32b8b9e7fc4486b08c6bfd32d9bed9280bd` |
| Append-only audit | `d93ecc41ce26387dacc8de0a272dd3046fe683adb76f6443897be7fb5b9e2676` |

This validates the ordinary CLI path. It does not claim that every registered
technique has automatic projection or a valid handoff to every other technique.
