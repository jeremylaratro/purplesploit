# IOC25 ESC8 separate-command operator proof — 30 November 2026

An owned-lab operator selected a stored low-privilege credential, scoped the
ESSOS CA, and ran read-only `discover --proposals`. The scan bound the CA host,
victim DC, `petitpotam` method, callback address, and an operator-supplied
host alias in one private proposal. A separate ordinary `purplesploit validate
run ESC8 --proposal ... --as-cred ... --yes --allow-destructive` command
accepted and rechecked that proposal. The CLI obtained a relayed DC
certificate, used it for PKINIT, and verified destruction of its issued PFX
and temporary cache. Its receipt reports `complete=true`, a positive terminal
fact, all five steps passing, and verified key-material cleanup. The
independent `adlab.score_proof` harness scored the unedited receipt **proved
1/1** against the reviewed CA truth facet.

The recovered DC machine NT hash and PFX were ingested into Purplesploit's
private credential store. A fresh `discover --as-cred` with the hash offered
`PASS-THE-HASH`; its separate proposal run authenticated successfully to the
scoped DC, according to NetExec and the Purplesploit receipt. The independent
harness scored that successor `not-proved` because its fixed pass-the-hash
truth list covers two specific principals and excludes this DC machine
account. This is an observed credential handoff and second authentication,
but it is **not** a certified IOC25 pair under the current truth facet.

The first proposal used the default coercion method and never captured a
certificate; it was interrupted before the 300-second listener timeout and
left no listener running. The second bound the explicit method and callback
but used Kali's older Impacket relay entry point and timed out with no
certificate. The same lab path succeeded with the newer Impacket toolchain
used in the earlier direct proof. Exposing that toolchain under the normal
`impacket-ntlmrelayx` command name made the separate CLI proposal succeed.
The clean Kali release package must include and qualify this dependency;
the current lab proof alone does not close the packaging gate.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-esc8-manual-20261130/`.
The scored ESC8 receipt is `session3/receipts/ESC8.json`; the independent
result is `score3.json`. The next-identity scan and successor receipt are
`scan4.json` and `session4/receipts/PASS-THE-HASH.json`. Forty-two public
outputs, proposals, and receipts matched no private credential value.
No issued PFX or cache remained in the successful run directory. The private
credential store and receipt files were mode 0600. Lab hosts, aliases, and
secrets were supplied outside product runtime.
