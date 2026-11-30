# ESC4 to DCSYNC: separate operator commands

The first owned-lab scan under a low-privilege identity correctly offered no
ESC4 proposal. A different identity previously gained through a proven
Targeted Kerberoast hop held a writable published template right. A fresh
`discover --bloodhound-rescan --proposals` under that stored credential
observed the template, issuing CA, and high-value principals. The bound ESC4
probe independently re-read the exact template/CA/host triple and offered
three proposals. An unbound or mismatched template remains unknown or
ineligible rather than being promoted from a graph edge alone.

The operator ran one proposal in a separate CLI invocation. The receipt has
`complete=true`, `terminal_fact.kind=cert_issued_and_used`, and verified
template rollback. Original and restored template JSON are equal, and no
`.key`, `.pfx`, or `.ccache` remained in the session. The run added one usable
credential to the private mode-0600 store. A third CLI invocation rescanned
as that gained identity and offered DCSYNC. A fourth separate CLI invocation
ran the bound DCSYNC proposal with a positive `replication_dump` terminal
fact. This is a concrete manual `ADCS-ESC4 → DCSYNC` handoff.

The independent harness scored both receipts `proved: 2`, `not_proved: 0`,
`inconclusive: 0` after copies received the reviewed CA/DC host IDs. The
original receipts remain unchanged. The raw ESC4 receipt alone scored
`not-proved` because that truth facet identifies the CA by host ID while the
CLI records its DNS name. Seven public outputs and receipts matched zero
private credential values. The CA issuance record remains a revocation
follow-up, as in the earlier automatic ESC4 proof.

The product change uses only observed graph, template, CA, scope, and runtime
probe facts. No lab identity, address, template, or password is embedded in
product runtime. This proves one compatible pair and does not close the
remaining IOC25 matrix or clean Kali packaging gates.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-esc4-manual-20261130/`.
SHA-256: ESC4 scan `aa8ab6942db62cc10431acea4881f4701789b6654a374872dfae69fad9536ed6`,
ESC4 run `b628382fe5d126cefc5282c0da8ad79c81bc0cbffbc9d14ecdd658c98371a05c`,
gained rescan `2ede89ad030d1396152e174c752eb861613f69f2cd49461633e5570d4b3cc1ac`,
DCSYNC run `f5389395c859931d64797c4117812aa7f22ddb20c8a0a485225530937de34b11`,
pair score `d775a1a78fbb97104b20b380969b51d011a78fe7e04769fbd9a1900d15447edb`.
