# PLAN-003 BloodHound-informed path ranking and GOAD proof (2026-11-29)

## Scope

`autopwn --execute --bloodhound-zip <collector.zip>` imports a local BloodHound
collector archive after explicit execution acceptance. For a DA goal, each
identity's eligible verdicts are ordered by shortest supported credential path
to a Domain Admin user. The graph is advisory: runtime probes, scope fences,
rollback checks, and terminal proof still govern execution. Unknown graph paths
preserve discovery order. Public audit records only `path_data_loaded`,
`path_data_unavailable`, and `path_candidates_ranked`; graph contents and
archive path are omitted.

The ranker uses transitive group membership and user-target ACL rights that
have a registered credential-producing executor: GenericAll, GenericWrite,
AddKeyCredentialLink, and ForceChangePassword. It does not claim to execute
arbitrary BloodHound edges or infer a path across unsupported object types.
The archive is a snapshot supplied by the operator; it is not recollected
automatically after each identity change. This run had one eligible candidate
at each identity, so no live candidate reordering was needed; ordering among
multiple candidates is covered by unit tests.

The interchange package now resolves exports on demand. This lets the
BloodHound importer run in the Kali validation container without loading
unrelated Aranum dependencies. The existing interchange API tests pass.

## Live evidence

- Collector ZIP: `validation/bloodhound-acl-live-20261129/live_acl_20261129055244_bloodhound.zip`, SHA-256 `1334a0c5cc782461143a8e62eeabbe6b15e6d58534e7d7ac5edde3c1f1782219`. It contains 620 ACEs represented as 303 principal/object pairs (78 nodes, 359 graph edges).
- Runner and receipts: `validation/autopwn-bh-nfs-goad-20261129-r2/` in the PLAN-003 GOAD research campaign. Report SHA-256 `fd0dada82bc2fdff26cb883cf3ced549f911c23b43c3f185785e113112919039`.
- `path_data_loaded` occurred once; `path_data_unavailable` did not occur.
- The fenced live path reached `S_DA`: unauthenticated NFS `SHARE-LOOT` recovered `khal.drogo`; `ADCS-ESC1` under that identity produced a usable `daenerys.targaryen` credential and verified rollback; `DCSYNC` under the DA identity completed the terminal proof.
- The transient NFS secret fixture was removed. `cred-store` and `loot-store` were removed. The public evidence contains no known GOAD account passwords.

## Validation

- 422 interchange, autopwn, and ranking tests passed locally.
- Ruff passed for changed Python files.
- The live GOAD run used production executors and runtime probes inside the Kali container, with the fresh BloodHound ZIP loaded by the new importer.
