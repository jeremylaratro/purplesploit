# IOC25 ordered handoff matrix — 30 Nov 2026

`python -m purplesploit.validation.handoff_inventory --ioc25 --matrix` emits
all 625 ordered pairs from the fixed IOC25 inventory. The reviewed data file
records nineteen pairs with a live operator handoff and a reviewable evidence
document. This is a claim about those observed target and identity conditions,
not a universal rule for any environment. Twenty-five pairs are
`incompatible` under the current proof-only GPO executor because it yields no
typed access product. The remaining 581 pairs are `unknown`; none is silently
promoted from the broader registry's static
`candidate` signal.

The reviewed pairs are:

| Producer | Consumer | Live route |
| --- | --- | --- |
| SHARE-LOOT | GENERIC-ALL | reviewed NFS four-hop path |
| GENERIC-ALL | ADCS-ESC1 | reviewed NFS four-hop path |
| GENERIC-ALL | SHARE-LOOT | retained CIFS service ticket used on the issuing SMB host |
| CONSTRAINED-DELEG-PT | SHARE-LOOT | issued CIFS service ticket used in a separate share scan and execution on that host |
| RBCD | SHARE-LOOT | issued CIFS service ticket used in a separate share scan and execution on that host |
| NTLM-RELAY | PASS-THE-HASH | separate SMB relay proposal yielded a host-local administrator hash, fresh scan and separate hash login; both independently scored proved |
| GENERIC-ALL | GENERIC-ALL | two distinct ACL targets, separate scan and execution at each hop |
| SHADOW-CREDS | GENERIC-ALL | isolated private hash handoff, separate scans and runs, both receipts scored proved |
| ADCS-ESC1 | DCSYNC | reviewed NFS four-hop path |
| ADCS-ESC4 | DCSYNC | separate ESC4 scan/run, gained-identity rescan, and separate DCSYNC run |
| ADCS-ESC1 | PASS-THE-HASH | retained NT hash, manual rescan, separate hash login |
| SHARE-LOOT | ADCS-ESC1 | shorter NFS-to-DA route |
| LAPS | SAM-DUMP | three separate operator commands |
| SAM-DUMP | PASS-THE-HASH | three separate operator commands |
| UNCONSTRAINED-DELEG | PASS-THE-HASH | separate CLI commands and independent hash login |
| PASS-THE-HASH | LSA-DUMP | host-bound admin hash, separate CLI commands, independent login |
| PASS-THE-HASH | SAM-DUMP | host-bound admin hash, separate CLI commands, independent login |
| SAM-DUMP | LSA-DUMP | verified RID-500 hash to same member, separate CLI commands |
| LSA-DUMP | GMSA-READ | member machine hash to DC LDAP, separate CLI commands |

The current GPO-ABUSE executor returns a terminal proof without a reusable
typed product. Its outgoing rows are `incompatible` with
`terminal_no_typed_product` under the current executor contract. A future
retained SYSTEM-access implementation would require a new review. Other
`unknown` rows need a target-aware compatibility decision and, where the
preconditions permit a handoff, a generic runtime test and live proof.

This matrix is an inventory and backlog for the pairwise gate. It does not
certify the 25 techniques or authorize a release. The full gate also requires
the per-technique failure/retention audit, compatible-pair coverage, and
clean Kali bundle qualification.
