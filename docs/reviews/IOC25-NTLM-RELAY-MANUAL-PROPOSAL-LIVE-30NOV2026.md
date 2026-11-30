# NTLM-RELAY SMB separate scan, execution, and credential handoff

The owned-lab fixture temporarily granted the coerced machine account local
administrator access on one relay target. It confirmed the grant through SAMR
before the operator run and restored the exact membership baseline in `finally`.
The normal CLI workflow stored a low-privilege starting credential privately,
ran a read-only scan over both the relay target and coercion source, offered one
mode-bound `NTLM-RELAY` proposal, and executed it in a separate command. The
receipt completed with a positive replication-dump terminal fact. A host-local
administrator NT hash entered the private credential store.

A new, separate scan using that stored local identity offered a
`PASS-THE-HASH` proposal. Its separate run authenticated on the same host with
a positive local-admin fact. The independent `adlab.score_proof` harness scored
both receipts **proved** (2/2, recall 1.0, precision 1.0). The fixture removed
the credential store, relay loot, raw SAM file, and temporary group grant.
Receipt SHA-256 values are
`49a95b71c0996908222d55b32bd40ce40481c702a48d5f895a8a36c341263a67`
for NTLM-RELAY and
`7a12ba3f5d19035caf3cf533936afc53362dfc13ee3945df4426fa2df38d4b73`
for PASS-THE-HASH. Scripts, public receipts, summary, and score are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-relay-manual-20261130/`.

The proposal now binds an explicit relay mode, target, and coercion source.
Both hosts must be in the operator's scan scope. The read-only probe evaluates
the selected target and selected transport; SMB signing-off cannot authorize
an LDAP mode. An LDAP RBCD proposal also requires and binds a separate cleanup
identity. An intermediate repeat returned `no_auth_landed` in the bounded
listener window; fixture cleanup succeeded and the subsequent identical
scoped run proved the route. This remains a reliability concern for the relay
transport, not evidence of a deterministic success rate.

The `ldap_rbcd` variant also passed a separate-command proposal run. A
low-privilege starting identity scanned the scoped LDAP target and coerced
host with a mode, callback DNS name, delegate account, and port selector. The
proposal carried the distinct rollback identity. Its separate run observed a
successful RBCD write, verified raw attribute removal, and left the fixture's
WebClient and DNS state restored. The independent harness scored the receipt
**proved** (1/1). Receipt SHA-256:
`f79d8696432e854eca30e5b4fe5e5b8ac8c52a47d7b2ea71ee611af4dc7faa05`.
The bounded fixture, receipt, status, and score are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-relay-ldap-manual-20261130/`.

These proofs close both tested relay modes' manual operator paths. They do not
close the complete IOC25 certification and compatible-pair matrix.
