# IOC25 LAPS automatic candidate discovery

The operator ran `purplesploit validate discover --proposals` in the owned
GOAD Kali container with a stored administrator credential and one member IP
in scope. No LAPS selector was supplied. A read-only LDAP computer query
found a readable LAPS attribute for that member, matched its directory DNS
name to the scoped IP, and bound the short computer name. The separate LAPS
probe reconfirmed the attribute using that name and returned a viable,
complete, copyable proposal. The public scan contained no credential-store
value or LAPS password.

This run proves candidate discovery and the operator handoff, not a new LAPS
terminal outcome. The stock lab's LAPS password previously failed local
authentication; the controlled positive fixture and later credential handoff
are recorded in
[IOC25-LAPS-POSITIVE-FIXTURE-30NOV2026.md](IOC25-LAPS-POSITIVE-FIXTURE-30NOV2026.md)
and
[IOC25-LAPS-SAM-PAIR-LIVE-30NOV2026.md](IOC25-LAPS-SAM-PAIR-LIVE-30NOV2026.md).

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-laps-candidate-20261130/`.
Public scan SHA-256:
`53488425072c935cd828689a68ababa9da6a0d47e1f149299b2dd8f8e8e99d5c`.
The complete 25-technique certification gate remains open.
