# ESC5 AIA PKI object proof — 29 November 2026

The existing ESC5 executor accepted only the NTAuthCertificates object. This
change accepts an explicit object or container under Public Key Services in
a forest Configuration partition. The ESC5 category remains
partial: CA server computer control, RPC/DCOM control, and downstream PKI
changes are separate paths.

In the owned GOAD lab, `purplesploit validate run ADCS-ESC5` targeted the AIA
container. The disposable fixture added an explicit operator ACE and created
a trustee account. The CLI added and independently read back a new GenericAll
ACE for that trustee, removed it, and verified its absence. The public receipt
reported `complete=true`, `terminal_fact.ok=true`, `rollback.verified=true`,
and `dirty=false`. A separate DACL read confirmed the trustee ACE was absent
after the CLI. The fixture then removed the operator ACE and trustee account;
the final DACL read confirmed both temporary ACEs absent.

The harness scored the receipt **proved** against an exact AIA-object truth
facet built from the fixture identity and external DACL observations (one
proved, zero not proved, zero inconclusive). Evidence is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc5-aia-live-9593d7/`.

The exact Orange Cyberdefense item `adcs/4/1` (“Vulnerable acl on PKI”) now has
an implemented directory-object ACL proof. `adcs/4/0` (ESC5 overall) stays
partial. The item ledger after this change has 37 implemented, 8 partial, and
29 unmapped ADCS rows out of 74. The full map has 54 implemented, 13 partial,
and 640 unmapped rows out of 707.
