# BloodHound ACL targets in the manual operator workflow

In the owned GOAD lab, `purplesploit validate discover --proposals
--bloodhound-rescan --scope-domain` collected fresh DC-only BloodHound
data from a stored low-privilege credential. The operator gave the DC IP as
the host fence and the AD domain as the domain fence. The scan offered a
GenericAll proposal bound to one observed user ACL target. Another observed
target failed its direct runtime probe and received no proposal. An earlier
scan using `--bloodhound-zip` produced the same viable target; the archive
was a discovery source, not the execution proof.

The operator ran the archive-sourced proposal in a **separate CLI invocation**.
The executor independently reconfirmed its ACL, recovered a target NT hash,
verified its terminal fact, and restored the temporary shadow credential.
The public receipt reports `complete=true` and `rollback.verified=true`.
Purplesploit added the new account's hash to the private store as index 6.

A separate `discover --as-cred 6 --bloodhound-rescan` authenticated with that
hash, collected a fresh graph, and offered a second GenericAll user target.
The operator ran that proposal separately. It also reported a positive
terminal fact and verified rollback, and stored the next account hash as
index 7. The independent `adlab.score_proof` harness scored this second
receipt **proved** against the reviewed GOAD truth facet. A final separate
`discover --as-cred 7 --bloodhound-rescan` authenticated and completed, with
no further direct ACL proposal. The first target is not in that truth facet;
its proof is the executor's terminal predicate plus the successful fresh
authenticated scan as the gained account.

The BloodHound collector removed its temporary archives after import.
Public scans, runs, receipts, and score contained none of the private
credential-store values. All lab identities and addresses came from operator
inputs or live data; the product runtime has no GOAD constants. This proves
one two-hop manual ACL route under the observed rights and leaves other ACL
techniques and the complete IOC25 matrix open.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-bh-manual-20261130/`.
SHA-256: fresh initial scan `0b7832d09628053762a04b275371bb62b2fd2bd84d80c6a7307cd9c51d721574`,
first run `1e83a8470caedc49d20ce8c3df703c7f1ab45895ea78e726363568ef2eb68af3`,
first rescan `d412cffcdec9b50c912f781512f3abbb89202399ae02559cb2e8c2d378d01b90`,
second run `384c1ee4120c701d0ee5a5c69757fcc7229f31b8fb939777c0feb08320e23c67`,
independent second score `2b5b6b12a8031ff1169fbe934788cbef9cc6266163c25386a8e1ad60641af3d3`,
final rescan `ed48f5df560fc6c1bceb9ab0041c0fa47c471744e0572e92285cd712e2b5bf78`.
