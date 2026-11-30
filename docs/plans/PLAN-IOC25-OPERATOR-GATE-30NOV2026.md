# Initial operational capability: 25 interchangeable AD techniques

Status: **open**. This is a priority milestone inside the full Orange Cyberdefense
coverage goal. The fixed inventory is `python/purplesploit/capabilities/ioc25.json`;
`purplesploit validate ioc` reports registration and recipe verification without
claiming the operational gate has passed. `ioc_certified=0` means no row has
been audited against the new complete matrix yet; existing live proofs remain
valid inputs to that audit. The 25 are a practical selection across
credential discovery, object control, delegation, ADCS, relay, and replication.
No measured prevalence ranking is claimed.

## Operator acceptance path

1. Set engagement domain, DC, host/domain scope, output directory, and a starting
   credential through the CLI or TUI. Store secrets privately and select an
   identity by store index or principal. A credential may be supplied during setup
   without persisting it.
2. Run a **read-only scan**. Combine direct LDAP/SMB/NFS/ADCS probes and optional
   BloodHound data. Report only in-scope, viable technique candidates, evidence,
   prerequisites, predicted identity or access product, and confidence. Unknown
   conditions stay unknown. The scan never claims that a path was executed.
3. Present a ranked route and an exact, copyable execution command. The operator
   accepts the selected route. An accepted route is bound to its scope, source
   identity, target, and evidence version; execution rechecks all prerequisites.
4. Execute one selected technique, require an independent success predicate, and
   record a typed product: password, NT hash, ticket, certificate, local admin
   access, or a controlled object. A successful tool exit alone is insufficient.
5. Apply the selected lifecycle: proof and verified cleanup, or retained access
   with an explicit private store entry. If rollback is dirty or unverified,
   halt the path. Keep newly gained credentials available during the current
   execution even when proof-only cleanup is selected.
6. Rescan as the gained identity. Show the next route and repeat. Stop on the
   requested goal, exhaustion, budget, kill switch, or dirty state. Both CLI and
   TUI must expose the same decisions and receipts.

The existing `autopwn --execute` implements a gated automatic loop and has live
three and four hop proofs. `autopwn --execute --review-hops` offers an
operator-approved decision before every technique, including each edge of a
composed path. It previews the whole path before the first prompt; a skip or
stop after an earlier edge triggers that edge's verified teardown. A gained
identity starts a new scan.
Existing `discover`, `run`, and `--as-cred` also support separate manual
commands. The interactive console's `validate` command now dispatches those
same CLI paths and redacts its history entry. `creds add` prompts privately for
an initial password or NT hash.
`discover --proposals --as-cred SELECTOR` now saves a private 0600 proposal for
each determined viable, complete, verified candidate and prints a stable ID plus
an exact `run TECHNIQUE --proposal ID` command. The run reconstructs the bound
host under the same stored identity, rechecks recipe/parameters, and repeats the
read-only probe; changed evidence or context stops execution. The private
proposal holds an evidence digest and public binding fields. For
`PASSWORD-SPRAY`, it also holds the private input file paths; the printed
command omits them and the separate run loads them from the proposal.
An operator can add
public selectors to the read-only scan, for example
`--param ASREP.principal=svc_example` or
`--param ADCS-ESC1.template=UserTemplate`. The probe checks that selected
object, and the proposal binds it across separate commands. The copyable command
also carries the scan's SMB/NFS transport; changing it invalidates the proposal.
Unverified and
unknown candidates remain in discovery but receive no executable proposal.
When in-scope ESC1 templates and issuing CAs are observed by a fresh ADCS
inventory, the scan offers a separate bound proposal for each pair. An
out-of-scope or incomplete inventory remains unresolved for operator review.
On a scoped DC, LDAP object rows also bind ASREP users and SPN service users
as separate proposals; a failed read leaves the ordinary unknown verdict.
The ASREP proposal has a separate-command live proof, private password
ingestion, manual rescan, and independent harness score. An ordinary
Kerberoast candidate yielded a roast hash but did not crack with the stock
wordlist. A separate controlled service-account fixture completed the
Kerberoast scan → proposal → run → private password ingestion → rescan
workflow; the fixture account was removed afterward. The existing harness
truth facet does not cover that temporary account.
On a scoped member host, a readable LAPS computer object binds the member
address and short computer name into one proposal. The separate LAPS probe
uses that computer name even when the scoped host is an IP address.
With an explicit domain fence, `discover --bloodhound-rescan --proposals`
collects fresh DC-only BloodHound ACL data and binds direct user-takeover
targets to separate proposals. An operator-supplied archive is also accepted
with `--bloodhound-zip`; a fresh executor probe is still required before
offer and again at acceptance. A live manual scan/run/rescan/run/rescan path
established two successive GenericAll account handoffs with verified cleanup.
The same graph now offers Targeted Kerberoast on a directly observed
GenericAll/GenericWrite user edge after a fresh executor probe. A separate
live proposal run recovered a password, authenticated as the target, verified
SPN removal, and supported a separate scan as the gained identity. Its new
target is absent from the existing harness truth facet, and the clean Kali
nonroot tool install remains a packaging gap.
Fresh BloodHound data and an exact writable-template/issuing-CA inventory now
also offer manual `ADCS-ESC4` proposals. A separate scan/run/rescan/run path
proved `ADCS-ESC4 → DCSYNC` with independent scoring of both receipts,
template restoration, and a private credential handoff.
The graph also offers Shadow Credentials on an observed GenericAll user edge
after an independent DACL and PKINIT probe. An isolated live operator session
proved `SHADOW-CREDS → GENERIC-ALL` through separate scan/run/rescan commands;
both receipts scored proved and the final gained identity authenticated.
The DCSYNC and NTDS-DUMP read-only probes now recognize NetExec's multi-line
`memberOf` result rows. A live administrator scan offered each as a separate
proposal, and separate runs of both scored proved in the independent harness.
Direct same-domain group GenericAll/GenericWrite edges now bind `ADD-MEMBER`
group proposals. A disposable ACL fixture passed fresh scan, direct probe,
separate proposal execution, membership readback, verified rollback, and
independent fixture cleanup; ordinary tested identities had no natural group
edge in this lab.
Direct WriteDacl edges over same-domain user or group objects now bind
`WRITE-DACL` proposals. A disposable ACL fixture passed fresh scan, direct
probe, separate execution, positive DACL readback, verified rollback, and
independent fixture cleanup.
Direct ForceChangePassword user edges also bind manual proposals while staying
excluded from the automatic rollback-required loop. A disposable account and
temporary ResetPassword ACE passed fresh scan, separate destructive-gated run,
private password ingestion, and a separate rescan as the gained identity.
The account and fixture ACE were removed; the original password is inherently
not recoverable, so this remains an irreversible operator choice.
The LSA-DUMP → GMSA-READ producer/consumer pair also passed distinct manual
scan, proposal, run, and rescan invocations, including a final rescan as the
recovered gMSA identity; both receipts scored proved.
The per-edge approval behavior has a reviewed four-hop live proof, and the
separate-invocation proposal flow has a live scan-and-run proof. Their evidence
covers those routes; the complete IOC pair and per-technique matrix is still open.

One current reviewed CLI invocation (replace all values with the engagement's):

```sh
purplesploit validate creds add --domain example.test --user analyst --output ./engagement
purplesploit validate autopwn --domain example.test --dc-ip dc.example.test \
  --scope-domain example.test --scope dc.example.test \
  --output ./engagement --as-cred analyst@example.test \
  --execute --yes --allow-destructive --review-hops
```

The second command first requires the global risk phrase, then a `yes`,
`skip`, or `stop` for each technique in a proposed path. `--proof-only` uses temporary
credentials and verified cleanup; `--retain-access` keeps supported access
and private artifacts. Both remain subject to their existing safety gates.

The reviewed four-hop CLI path has [live proof](../reviews/IOC25-REVIEWED-FOUR-HOP-LIVE-30NOV2026.md)
with an independent 3/3 score. The complete IOC gate remains open.

## What counts as proved

For **each** of the 25 unique executor IDs:

- An ordinary operator CLI path runs the technique with supplied or discovered
  parameters. If the TUI advertises the technique, its path has equivalent
  semantics. Both SMB and NFS SHARE-LOOT variants are required.
- A live run against an authorized fixture establishes the technique-specific
  outcome through a second observation (fresh authentication, access check,
  object readback, ticket use, or independent scorer). Fixture requirements,
  receipt location, and limitations are recorded. No lab identity, address,
  password, or path is embedded in product runtime.
- Failure, wrong identity, stale evidence, out-of-scope target, interruption,
  and partial mutation cases have meaningful tests. Writes have verified
  rollback; retained access has explicit private artifacts and a later-use
  check. Read-only or terminal techniques use the applicable subset.
- The typed output is consumed by at least one compatible, **different**
  technique or by the next authenticated scan. A technique that cannot yield
  a reusable product is classified as an information or terminal node; no
  fictitious credential edge is created.

The gate closes only after all 25 rows meet these checks, all compatible
producer/consumer types have pair tests, representative three and four hop
paths pass with scan/execute/rescan boundaries, and the reviewed operator
workflow runs end-to-end. A 25/25 registry count or `verified_recipe=True`
alone does not close it.

## Executable work packages

| Package | Deliverable | Exit check |
| --- | --- | --- |
| IOC-0 inventory | Fixed 25 IDs, required SHARE-LOOT variants, honest CLI status | Manifest and CLI tests; no false completion claim |
| IOC-1 setup and scan | Private starting credential entry, scope profile, read-only multi-source scan | Operator can supply inputs once and get evidence-backed candidates |
| IOC-2 reviewed hop | Ranked route, stable proposal ID, exact command, recheck on acceptance | One operator-approved hop yields a typed, independently verified product |
| IOC-2a automatic hopping | Reuse the same candidate, proof, and lifecycle contract in `autopwn --execute` | Gated automatic rescan follows only verified products and halts on dirty state |
| IOC-3 composition | Typed producer/consumer contract and compatibility matrix | Every compatible pair runs through scan → hop → rescan; incompatible pairs have explicit reasons |
| IOC-4 depth | Three and four hop paths, cleanup and retention choices | CLI and TUI paths prove terminal access with no skipped rollback or identity change |
| IOC-5 proof | Live fixture matrix for all 25, scorer, failure and interruption cases | Every row has reviewable evidence and the gate status can close automatically |
| IOC-6 package and release | Versioned Kali extras inventory, hash-pinned offline wheelhouse, venv tarball, clean-box qualification, release tag | All non-Kali tools present; exact artifact proves both operator modes; release only after completion gates |

The `PASSWORD-SPRAY` executor is registered with a bounded, private-input
workflow and an owned-lab CLI plus independent login proof. `LAPS` has a
controlled live fixture proof, including a private credential-store handoff;
the untouched lab value remains a failed local login. `GPO-ABUSE` now has
linked-client executor and ordinary CLI proof with independently scored
cleanup; it is a terminal node with no reusable capability.
Both NTLM-RELAY variants and UNCONSTRAINED-DELEG have ordinary CLI live
proof with independent scoring. All 25 recipes are marked verified, while the
complete IOC proof and interchangeability matrix remains open.
The existing general spray manager's successful attempt/result serialization can
include a password. The validation executor uses a public receipt allowlist,
private inputs, an attempt ledger, lockout stop, and fresh authentication check.

## Selection rationale and references

The source taxonomy is the pinned Orange Cyberdefense mind map already stored
in this repository. MITRE ATT&CK describes credential theft from files, SAM,
LSA, and NTDS, Kerberos roasting, pass-the-hash, and replication as distinct
behaviors; BloodHound models identity and object-control attack paths. These
sources support breadth of the selection, not a numerical frequency claim.

- [MITRE ATT&CK Enterprise technique index](https://attack.mitre.org/techniques/enterprise/)
- [SpecterOps BloodHound ADCS attack paths](https://specterops.io/blog/2024/01/24/adcs-attack-paths-in-bloodhound-part-1/)
