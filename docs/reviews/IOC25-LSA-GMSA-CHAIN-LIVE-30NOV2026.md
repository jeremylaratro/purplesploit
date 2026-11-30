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

Research-only setup and artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/lsa-gmsa-20261130/`.
Run `run-2361b812` removed its private credential store. SHA-256 digests:

- LSA-DUMP receipt: `d84f00a254b40fa49e95d8dbe3c69c8a8a4be7bb51e3e86afb3bf8ce2b108b81`
- GMSA-READ receipt: `cd6c25c12b9cfd06976391348284cce7740ef5232bf31a4ba8e56ca997d7e2d2`
- Independent score: `fa191df156337af45db31c08da7f9f51b9a11f1f9c3158eb684aa0d04480ad00`
