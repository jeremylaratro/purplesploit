# PLAN-003 BloodHound ACL import check — 29 Nov 2026

The `interop.bloodhound` importer now accepts a collector ZIP directly and
preserves `Aces` from users, groups, computers, domains, OUs, GPOs, and
containers. For each principal/object pair it creates one directed `acl_right`
graph edge and retains every distinct right and inheritance flag in
`acl_entries`. The existing collector export still covers its original four
object types; generic graph JSON retains the new relationships.

A fresh, read-only `bloodhound-python -c ACL,Group,ObjectProps --zip` collection
from the owned GOAD ESSOS domain used the low-privilege `khal.drogo` identity.
The collector exited successfully. The raw archive contains **620 ACEs**; the
importer retained **620 ACL entries** across 303 principal/object pairs in a
78-node graph. It resolved the known `khal.drogo` GenericAll ACE over
`viserys.targaryen`. Two unrelated typed references remained unsupported.

This proves ingestion of the current lab's ACL evidence. Autopwn does not yet
rank or select execution paths from these edges, and an imported ACE is a
candidate relationship, not a successful exploit. That selection layer and
its end-to-end chain proof remain in the active North Star scope.

Evidence root: `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/bloodhound-acl-live-20261129/`

| Artifact | SHA-256 |
| --- | --- |
| `run.py` | `5e0feb6b6275ea38a14090b980538f3edfe2dfc0271d84cbdea165d10f9b2576` |
| `summary.json` | `47b4fb605a4e35f1ee55b6d88aa248dd0684f96fdf3c4afebd2f17a545d4901e` |
| `live_acl_20261129055244_bloodhound.zip` | `1334a0c5cc782461143a8e62eeabbe6b15e6d58534e7d7ac5edde3c1f1782219` |
