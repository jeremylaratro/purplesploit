# IOC25 RBCD manual proof — 30 November 2026

An operator identity in the owned lab scanned a scoped DC with Purplesploit,
selecting a separate cleanup credential through `--cleanup-as-cred`.
The scan read its computer DNS object, machine-account quota and domain
functional level, then checked the exact computer DACL. A temporary, direct
FullControl ACE made the target writable for this controlled fixture. The
scan offered one bound RBCD proposal with the computer host, CIFS SPN, and
cleanup selector in its exact command. Without a cleanup identity, the scan
keeps the candidate for review and offers no executable proposal.

A separate `purplesploit validate run RBCD --proposal ... --as-cred ...
--cleanup-as-cred ... --yes` invocation rechecked the prerequisites. Before
creating a computer, the executor positively read an empty RBCD security
descriptor. It created the controlled account, wrote the delegation right,
obtained an S4U ticket, and authenticated to SMB as the impersonated identity.
It flushed the RBCD attribute and deleted the controlled account through the
separately stored cleanup identity. The receipt reports `complete=true`,
`rbcd_access.ok=true`, and verified rollback. The independent harness scored
the original receipt against the reviewed `dc02` truth facet as **proved 1/1**.

The fixture's `finally` cleanup removed its temporary ACE. Independent reads
confirmed the ACE absent, the RBCD attribute empty, and the created computer
absent. The ticket entered Purplesploit's private store as a CIFS credential
scoped to the target host. A fresh `discover --as-cred` under that ticket
offered `SHARE-LOOT`; a separate `run SHARE-LOOT` consumed it and returned a
positive, bounded share inventory. This is one observed compatible handoff.
The inventory was intentionally partial and is not a target-specific
SHARE-LOOT certification.

The initial controlled run on another DC proved ticket-backed access but
failed verified rollback because the low-privilege account lacked the right
to delete its quota-created computer. Purplesploit marked it dirty and
incomplete. The fixture removed that computer with the cleanup identity and
independently checked its absence before the successful run. The product now
fails closed when the RBCD attribute is populated or unreadable; it cannot
flush somebody else's grant. Long operator names receive a valid,
operator-derived computer name. The SMB ticket checker uses Impacket when
NetExec cannot consume a service-only cache without explicit DNS settings.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-rbcd-manual-20261130/`.
The scored receipt and public operator outputs are under `north/`; the first
dirty run is retained in the root of that evidence directory. Thirty-six
public outputs, proposals, and receipts matched no private credential value.
No lab identity, address, secret, or host mapping is embedded in product
runtime. The independent harness's host alias was supplied by the operator
from the owned lab's source configuration.
