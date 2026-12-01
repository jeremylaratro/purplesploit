# Plan: operator-led scan and single-hop execution (v1)

Date: 30 November 2026. Source audit: `docs/reviews/OPERATOR-V1-GATE-AUDIT-30NOV2026.md`.

## Contract and operator experience

One command accepts the starting AD identity and scope, optional Nmap and BloodHound evidence, and any number of labeled, already mounted SMB/NFS roots. It performs read-only AD discovery, starts a bounded share-search subprocess, writes a private run directory, and returns reviewable AD proposals plus a share-job ID and progress-log path. **The scan never executes a proposed AD technique.** The operator chooses one proposal and runs it in a second command. If the run proves access, Purplesploit stores its typed result; the operator can select that result for a new scan or export it for manual use. The share job reports its own completion and findings without blocking the operator's AD review.

Proposed CLI shape (names are design targets, **not available in the current CLI**):

```text
purplesploit validate scan --domain example.test --dc-ip 10.0.0.10 \
  --user analyst --password-prompt --scope-domain example.test \
  --nmap hosts.xml --bloodhound-source collection.zip \
  --mounted-smb team=/mnt/team --mounted-nfs docs=/mnt/docs \
  --output ./engagement
purplesploit validate scan status JOB_ID --output ./engagement
purplesploit validate run TECHNIQUE --proposal PROPOSAL_ID --as-cred 0 \
  --domain example.test --dc-ip 10.0.0.10 --output ./engagement
purplesploit validate creds list --output ./engagement
purplesploit validate creds export INDEX --file ./private-result --output ./engagement
purplesploit validate scan --as-cred INDEX --domain example.test \
  --dc-ip 10.0.0.10 --output ./engagement
```

`--password` can remain for existing scripted use; add terminal prompt or private file input for ordinary interactive operation so a secret need not enter shell history. A scan must state what was used, excluded, incomplete, and still running. Identity selection must bind proposals to the stored starting identity; a changed credential or stale prerequisite invalidates a proposal at execution.

## Executable work packages and exit gates

| Order | Work package | Deliverable and exit gate |
| --- | --- | --- |
| 1 | **Operator entry and identity.** Add `scan` as the one entry point. Seed supplied raw credentials into the private store once, then run proposals under that exact selected identity. Preserve `discover`/`run` behavior while exposing clear scan output and paths. | One command with the four required AD fields produces a stable run ID, identity index, candidate summary and proposal commands. No attack runs during scan. Wrong or missing identity produces an explicit error. |
| 2 | **AD source aggregation.** Parse Nmap XML into host and service hints. Accept repeatable BloodHound zip or JSON-directory sources; combine with direct LDAP/ADCS probes. Normalize and deduplicate candidate provenance. Apply domain/DC/host fences before probing; report rejected or failed sources, not silent omission. | Fixture scan shows which in-scope Nmap hosts and graph edges were used and why others were rejected. Graph unavailable still yields direct-query results and an explicit partial-coverage status. No source can enlarge the declared scope implicitly. |
| 3 | **Mounted-share worker.** Accept repeatable labeled SMB/NFS mount roots and scan them in a separate process using the existing bounded loot rules and private loot store. Restrict traversal to each root, including symlink handling; enforce depth, entry, file-size and time budgets. Persist job ID, terminal state, counts, coverage and secret-free progress log. | `scan status JOB_ID` and a log file show running/completed/partial/failed states and counts while scanning. Two roots can run in one engagement. Interrupt/restart leaves an honest partial result and no lost or duplicated findings. |
| 4 | **Handoff and manual use.** Route successful AD `run` results and named share credentials through typed private storage. Mark recovered-but-unverified material separately from independently authenticated usable access. Add an explicit private, owner-only export for supported password/hash/key/file types; keep secret values out of receipts, default output and progress logs. Coordinate store writes between foreground execution and share worker. | `creds list` identifies provenance, status and selector; `--as-cred INDEX` rescans with the selected identity; `creds export` writes only to a new `0600` file and never prints a secret to redirected output. Conflicting writers cannot drop entries. |
| 5 | **End-to-end certification.** Add a synthetic cross-source acceptance fixture and run an owned-lab operator proof using the public CLI only. Record command, redacted inputs, outputs, receipts, job status and independently observed access. | All checks below pass and a dated review names the exact commit, environment, gaps and result. Then merge to `main`. |

## V1 acceptance checks

1. Start with a low-privilege AD account, explicit domain/DC, Nmap XML, BloodHound collection, and at least one mounted SMB plus one mounted NFS root. One `scan` invocation yields AD proposals and a share-job ID. The operator can read a progress log while the share worker runs.
2. The scan makes no AD mutation. Every proposal identifies its input source, required identity, target, expected effect and command. Source failures and incomplete share coverage are visible.
3. Choose one proposal. `run --proposal` rechecks it; a successful action produces a receipt and typed access/credential record. Demonstrate that the new identity authenticates independently, then manually run `scan --as-cred` and see candidates appropriate to that identity.
4. Recover one named share credential and one generic secret in fixtures. The named credential is stored with provenance and a truthful usability state; the generic secret stays in the private loot store. Neither value appears in stdout, receipts, job state or progress logs.
5. Export a selected supported credential to a new owner-only file and verify manual use outside Purplesploit. Refuse overwrite, invalid index and unsupported type with clear errors.
6. Exercise wrong credentials, stale proposal, out-of-scope Nmap/BloodHound data, an unreadable mount, symlink escape attempt and interrupted worker. Results remain bounded, secret-free and visibly partial or failed instead of appearing complete.
7. Run the same fixture suite with neutral domains/hosts. Inspect runtime code and defaults for lab-specific constants. A separate owned-lab proof must set its own environment values outside the engine. No GOAD material may be hardcoded in runtime paths.

## Boundary

V1 certifies the operator-led **one hop at a time** loop and the mounted-share search workflow. Automatic scan/execute/repeat, arbitrary multi-technique interchangeability, the full 25-technique IOC certification, release packaging, and a new release remain later gates. Their existing primitives may be reused, but their completion must not be inferred from this v1 gate.
