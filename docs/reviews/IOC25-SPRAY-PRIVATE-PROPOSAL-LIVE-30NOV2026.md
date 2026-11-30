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

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-spray-proposal-20261130/`.
The public scan output SHA-256 is
`2fd8eb5ee4d8e42186792a56c8bb97f2fa93b29a2faf40eba4da8a99c95c2f81`.
