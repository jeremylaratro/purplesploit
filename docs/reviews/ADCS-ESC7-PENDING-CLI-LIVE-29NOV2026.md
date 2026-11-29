# ESC7 pending-request CLI proof — 29 Nov 2026

The installed `purplesploit-validate run ADCS-ESC7-PENDING` command completed
the missing CA approval route in the owned lab. It created a pending SubCA
request and saved its private key, issued the exact returned request ID,
retrieved the certificate with the matching key, authenticated as the selected
identity through PKINIT, and proved SMB ticket access to the domain controller.
All six recorded steps were positive, the terminal fact was positive, and the
local `.key`, `.pfx`, and `.ccache` files were destroyed with verified absence.

The running CA initially lacked the configured low-privilege ESC7 ACL. A
temporary lab fixture granted the account both CA manager and certificate
officer rights. Officer rights alone reached the pending request but the CA
denied issue-request. The successful CLI run used both rights; both were
removed afterward and a fresh CA ACL read confirmed their absence. The proof
therefore covers a configured ESC7 surface, not the stock CA state.
The sanitized readback is saved as `ca-acl-readback.json` in the evidence root.
It shows only the Administrators group in the two CA role lists. The issued
CA request record remains, and request 75 has a revocation follow-up advisory;
local key destruction does not revoke that certificate.

The operator then ran `autopwn --execute --as-cred` against the private store
entry recovered by this route. Production discovery selected DCSync under the
new identity and reported `goal_reached: true`, with no password argument in
the resume command.

The final installed **single-command autopwn** run started as the configured
low-privilege account, discovered the ESC7 CA surface, executed
`ADCS-ESC7-PENDING`, entered the recovered identity, scanned again, and
executed `DCSYNC`. It reported `goal_reached: true`. The route and discovery
fixes were exercised through the CLI, without a Python discovery callback.
The command used the generic `--host-alias` options for the CA and DC because
the lab's proof truth keys on canonical host IDs. Autopwn now writes a public
receipt for each completed hop; the independent harness scored both receipts
`proved` (2 proved, 0 not-proved, 0 inconclusive). The six operator-produced
public files in the final run were checked against known lab passwords with
zero matches, and no private key files remained. Private credential stores
were cleared.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-esc7-pending-autopwn-scored-20261129/`.

The exact mind-map ledger now maps `adcs/3/6`, `3/8`, and `3/10` through
`3/14`; `adcs/3/5` remains partial because operator-driven officer
self-assignment (`3/7`) is still open. ADCS item counts are 31 implemented,
9 partial, 34 unmapped out of 74. Full interchangeability across every
compatible production technique remains open.
