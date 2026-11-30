# IOC25 bound proposal: separate-command live check

From `net0srv`, the owned Kali container used the branch code with the
operator's existing private credential store. A read-only Purplesploit scan
selected one in-scope ESSOS host and bound `SHARE-LOOT.hosts` to that host.
The scan reported `SHARE-LOOT` viable with no unknown prerequisite and printed
a proposal command that included the external credential-store directory and
the SMB transport. It placed the proposal in the private output directory.

The printed command was executed as a separate Purplesploit invocation after
the operator confirmation. It loaded the stored starting identity, accepted
the bound proposal, repeated the read-only probe, and completed the SMB share
inventory. The receipt reports six shares discovered, four listed, 42 files
inventoried, and two administrative shares denied. Thus coverage is partial;
no credential was gained in this run. This checks the reviewed command handoff,
including a store outside `--output`, without claiming complete share coverage
or technique-wide certification.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-manual-bound-20261130/`.
The scan output SHA-256 is
`f08fb9a3a75e2c7951fc56ecbdb2d586c7d0d0f9846bce1d75630cd0ab51f235`;
the separate run output SHA-256 is
`e1dd5db77d3172b276d0b93d307de59d280c14583d3390284e5f4d06fbed80f9`.
The full IOC25 certification gate remains open.
