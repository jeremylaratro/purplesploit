# IOC25 LSA to gMSA handoff — 30 Nov 2026

An owned GOAD Essos member's ordinary `run LSA-DUMP --as-cred` command
recovered its machine account NT hash and independently authenticated it over
SMB. A separate ordinary `run GMSA-READ --as-cred` command selected that
stored hash, authenticated to the DC over LDAP, read one managed-password NT
hash, and verified the recovered gMSA hash through a further LDAP login. A
second NetExec LDAP login outside the executor confirmed the final credential.
The independent harness scored both unedited CLI receipts **2/2 proved** with
zero not-proved or inconclusive receipts. The private store was removed.

The first operational run completed both commands and independent logins, but
its gMSA receipt reported the machine credential's NetBIOS realm instead of
the configured DNS domain. The scorer correctly marked that receipt
`target_not_vulnerable`. The credential re-scope code was fixed to preserve
the configured DNS domain when a recovered realm is its exact short alias.
The second run produced fresh, unedited receipts that scored 2/2.

A synthetic non-GOAD chain test carries the LSA-produced machine NT hash into
GMSA-READ on a different host. The gMSA-specific capability-backed state is
established only when a recovered managed-password hash authenticates
independently; failed authentication yields no usable chain product. The
runtime carries no GOAD targets or credentials.

## Separate manual scan, proposal, run, rescan proof

In a later operator workflow, a read-only member-host `discover --proposals`
scan offered LSA-DUMP from a stored administrator identity. The operator ran
that proposal in a separate CLI invocation. Its receipt was independently
scored **proved**, and the recovered machine NT hash entered the private
store as index 10. A separate DC `discover --as-cred 10 --proposals` scan
authenticated as the machine and offered GMSA-READ. The operator ran that
proposal separately; its receipt was independently scored **proved**, and
the recovered gMSA NT hash entered the store as index 12. A final separate
`discover --as-cred 12 --proposals` authenticated and produced the next scan.
The public files contained none of the store's credential values.

Research evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-lsa-gmsa-manual-20261130/`.
SHA-256: member scan `a9234d81eb993543a0ff14301a4e1ea99dbf7e799196622fa1ddf2df37f6ddf7`,
LSA receipt `6764ab252f6cf5dd948dd8f369bc85b1684e3c05340d032b541c3db6d2563724`,
LSA score `a06760efe1a13256645ef3e8c2dc3b9c964c0d16b12e78d41c275c524e1abf42`,
machine rescan `cdff33d06db0c9ea669e823baae22d26918461762e04aa2604c6e4a6642c21f2`,
GMSA receipt `74bc12458d96d7458426f527be68de82884b23614f65f16540ded96220af723e`,
GMSA score `30e4dba0ff4d0866ded5dacfe3fbec1461811fc66b05cae906c4063e43b8f813`,
final rescan `954003e716db8011b5998a3291acac4f904e6aaf1d9b7a95ef8b553a41ea1d26`.

Research-only setup and artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/lsa-gmsa-20261130/`.
Run `run-2361b812` removed its private credential store. SHA-256 digests:

- LSA-DUMP receipt: `d84f00a254b40fa49e95d8dbe3c69c8a8a4be7bb51e3e86afb3bf8ce2b108b81`
- GMSA-READ receipt: `cd6c25c12b9cfd06976391348284cce7740ef5232bf31a4ba8e56ca997d7e2d2`
- Independent score: `fa191df156337af45db31c08da7f9f51b9a11f1f9c3158eb684aa0d04480ad00`
