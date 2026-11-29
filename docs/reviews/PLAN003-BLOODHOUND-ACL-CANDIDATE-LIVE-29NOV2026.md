# PLAN-003 BloodHound ACL candidate and local key cleanup — 29 Nov 2026

The autopwn loop now projects direct user-target ACL rights held by the active
identity into bound, target-specific candidates. Supported mappings are
GenericAll/GenericWrite → `GENERIC-ALL`, AddKeyCredentialLink →
`SHADOW-CREDS`, and ForceChangePassword → `FORCE-CHANGE-PASSWORD`. Each
candidate passes the existing runtime probe and eligibility gate before any
executor can run. The bound directory object is passed to the same executor
that was probed; it is not mistaken for a network host in the scope fence.
The `GENERIC-ALL` RBCD pivot still fences its target as a network host.
Unsupported ACL rights and cross-domain user targets do not create candidates.

The ForceChangePassword mapping remains visible but is excluded from autonomous
execution because the current driver requires verified rollback between hops;
a password reset cannot restore the prior secret. Group-derived rights and
other BloodHound object types are not yet projected. These are explicit limits
of the current candidate layer, not a claim of general graph execution.

## Owned GOAD result

The fenced run began without configured credentials. A temporary NFS `.env`
produced `khal.drogo`; the per-identity BloodHound refresh then exposed the
owned lab's direct GenericAll right over `viserys.targaryen`. The production
`impacket-dacledit` probe confirmed the ACE. Autopwn automatically projected
`GENERIC-ALL` with `target=viserys.targaryen`, executed its shadow-credentials
pivot, recovered a usable NT hash, verified restoration, and entered the new
`viserys.targaryen` identity. The run was deliberately limited to two executed
hops; it did not attempt a DA proof. `path_candidates_projected` and
`path_data_refreshed` each occurred twice (for khal and viserys).

The first live run exposed a cleanup defect: Certipy's `shadow auto` left a
world-readable `.ccache` in the output directory even though its AD attribute
restore succeeded. That file was removed immediately. Both `GENERIC-ALL` and
`SHADOW-CREDS` now run Certipy's shadow command in a private temporary directory
that is removed before rollback is marked verified. The fresh second run
repeated the successful ACL hop and left no `.ccache`, `.pfx`, private
collection archive, credential store, or loot store. No known GOAD password
appeared in its public evidence files.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-bh-acl-candidate-goad-20261129-r2/`.
`report.json` SHA-256:
`6a91825e086c2607316b089a8f5c16cbc6935ac4fab9fe1c48e5d595224ed501`.
`generic-all-receipt.json` SHA-256:
`e9c564406dc9e2145b9f12dd5e1ab565ac949f2fd384de903ea648782d24aa3d`.
The independent ad-lab-harness scorer, with the live-verified GOAD truth
anchor merged in PR #26, returned `proved: 1`, `not_proved: 0`,
`inconclusive: 0`. `score.json` SHA-256:
`e7473dec7c5ff06701edbb517ea1ec5e085d943de93c5dc61007d74e2b27f4e0`.

The proof used a selected production NFS probe for the initial hop, then the
new BloodHound projection without a selected ACL finding. A future run must
show unrestricted discovery choosing a complete DA path.
