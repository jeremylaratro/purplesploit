# IOC25 password-spray proposal privacy check

In the owned GOAD Kali container, Purplesploit ran a read-only scan using
the prior bounded spray fixture's private user and password files. It returned
`PASSWORD-SPRAY` as determined viable and printed a separate-command proposal.
The public scan output contained neither private file path. The mode-0600
proposal stored the paths and file identity/size/change timestamps, so the
later command can load them privately and reject a changed input before
execution. Unit tests exercise the separate-command hydration and stale-file
rejection.

This run did not execute another spray: the fixture's earlier live proof already
used its candidate, and repeating it would add no certification evidence.
The scan alone establishes proposal creation and path privacy, not a new
successful credential gain.

## Accepted proposal and identity handoff

A later isolated operator session completed the missing boundary. It seeded one
starting credential in a private store, ran `discover --as-cred 0 --proposals`
with the same bounded private inputs, accepted the printed proposal in a
separate `purplesploit validate run PASSWORD-SPRAY --proposal ID` command, and
ran `discover` under the newly stored password credential. The public proposal
omitted the input paths, the run returned `complete=true` with a successful
fresh SMB authentication fact, and the store contained exactly one matching,
usable gained password. The follow-up scan returned 64 rows and two proposals.
The isolated session removed its private store and proposals afterward.

A separate NXC SMB login with the same privately held candidate succeeded.
The independent harness now anchors this bounded fixture in its GOAD truth
facet and scores the public `PASSWORD-SPRAY` receipt `proved` (1/1). This
closes the separate-command operator path for this bounded case; the full IOC25
certification gate remains open.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-spray-manual-20261130/`
(`status.json`, `external-login-check.json`,
`session/receipts/PASSWORD-SPRAY.json`, `score-reviewed.json`). Harness
truth/review: `ad-lab-harness` main `bac15af` (PR #43).

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-spray-proposal-20261130/`.
The public scan output SHA-256 is
`2fd8eb5ee4d8e42186792a56c8bb97f2fa93b29a2faf40eba4da8a99c95c2f81`.
