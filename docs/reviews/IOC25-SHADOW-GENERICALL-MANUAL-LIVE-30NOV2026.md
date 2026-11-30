# Shadow Credentials to GenericAll: isolated manual handoff

An owned-lab operator session began with a private credential store containing
only one low-privilege password. A fresh, scoped BloodHound scan observed a
GenericAll user edge. Purplesploit independently confirmed that exact DACL
right and PKINIT availability, then offered a bound `SHADOW-CREDS` proposal.
The operator executed it in a separate CLI invocation. Certipy recovered the
target NT hash and restored the temporary key credential; the receipt reports
`complete=true`, a positive `secret_recovered` terminal fact, and verified
rollback. The independent harness scored that receipt **proved**.

Purplesploit added the recovered NT hash to the isolated private store as
index 1, with `SHADOW-CREDS` as its source. A separate
`discover --as-cred 1 --bloodhound-rescan --proposals` authenticated with it,
collected a fresh graph, and offered a GenericAll proposal for another user.
The operator ran that proposal in a separate CLI invocation. Its terminal
predicate and rollback were positive, and the independent harness also scored
it **proved**. That run stored the second user's NT hash as index 2. A final
separate scan authenticated as index 2 and completed. These are distinct
scan → proposal → run → rescan → proposal → run → rescan processes, with no
operator-supplied target selector after the first scan.

Public scans, runs, and scores matched none of the three private credential
values. The lab identities and addresses came from operator inputs and fresh
observations. The product runtime has no GOAD constants. This proves the
reviewed `SHADOW-CREDS → GENERIC-ALL` ordered pair under those observed
conditions; it does not establish the other unknown IOC25 pairs.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-shadow-genericall-20261130/`.
SHA-256: initial scan `9300f1087a7014c7f869242a80352ffd18ed223d48db014fb7e15a4ffd74766f`,
Shadow Credentials run `c2ef37e5f3a3ee3c071c94594235a01a535b4e263a28022a7da1c91e6171c7ab`,
Shadow Credentials score `bb9a2471502bf5c9b7960c292cc9b4502d702611df00d7b96c6237fb31df2f6d`,
first rescan `eb6f908200ff166b1c57666d664be30187ba9b63b8305dd7173dd04c75b0b84c`,
GenericAll run `93fc54c7c76337a42063456929178908612a3b0e2ebb20cf4abb738997524a14`,
GenericAll score `2b5b6b12a8031ff1169fbe934788cbef9cc6266163c25386a8e1ad60641af3d3`,
final rescan `1d6fec2788c4d2b4924657c322f5c36313da5639b992a6f98e89639292c5c70f`.
