# ESC14 Scenario A live review — 29 November 2026

## Scope and operator path

The installed `purplesploit validate run ADCS-ESC14` command was used from the
Kali container against the owned AD lab. The fixture was a temporary computer
account with a Machine template certificate and temporary write control over a
target's `altSecurityIdentities` attribute. Product code and tests contain no
lab domain, address, account, CA, password, or hash literal.

Run `esc14-proof-100ebef50a` completed with all nine steps true, including a
target-bound cache login. Rollback was independently read back as verified.
The fixture's ACL, computer account, and target mapping were removed.

Run `esc14-rescan-877700fe2f` used the same public CLI surface to prove an
operator handoff: ESC14 completed, the target credential was stored privately,
then `purplesploit validate run DCSYNC --as-cred` completed as that target.
Both terminal facts were true. The private store was cleared; fixture cleanup
again confirmed the ACL, account, and mapping removed. The run's public
receipts and fixture result are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc14-rescan-877700fe2f/`.

The independent DCSYNC scorer returned `not-proved` for this run because the
receipt had no scorer-recognized host alias. This is a proof-metadata gap, not
an alternate positive score. The CLI receipts, target login, and DCSYNC result
are the evidence for the handoff claim.

## Chaining and limits

The real ESC14 and DCSYNC executors are covered by an injected-runner test of
`autopwn.execute`: operator identity → ESC14 ticket → re-scan as target →
DCSYNC, with verified rollback required before the second hop. The execution
wrapper forwards noninteractive Certipy prompt input, which the live diagnosis
showed was necessary when the certificate's subject differs from the mapped
target. The operator can perform the same handoff with `validate run` and
`--as-cred`; see `docs/ADCS-ESC14-OPERATOR.md`.

This is partial coverage of the exact ESC14 mind-map item. Scenario B–D and
nonempty target mapping baselines are not implemented. Automatic discovery and
execution against the live lab were not exercised in this proof. Neither the
live CLI path nor the test establishes that every other registered technique
can follow ESC14.
