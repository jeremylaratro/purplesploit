# ADCS CA signing-key handoff

## Operator outcome

An operator supplies a CA host, CA configuration, and an authenticated identity through
`purplesploit validate`. The engine backs up the CA certificate and private key, verifies
the local PFX, removes and independently checks all temporary CA-side artifacts, then
passes an in-memory, secret-bearing PFX capability to `GOLDEN-CERT`. A standalone run
reports proof without printing or persisting the key. The existing `--ca-pfx-file`
continues to support an operator-owned bundle.

## Executable slices

1. Register `CA-KEY-BACKUP` as an explicit CLI technique with host and CA selectors.
   Gate its remote service execution and sensitive key retrieval with the destructive
   confirmation. Require a preflight that confirms Certipy's fixed service and backup
   paths are absent, so cleanup cannot delete another operator's material.
2. Run Certipy in a private local directory. Verify a single, bounded PFX contains
   both a certificate and a private key. Independently remove the CA-side service and
   temporary files on success, failure, timeout, and interrupt; read back their absence.
   Failed or unverified cleanup halts the chain and never produces a key capability.
3. Add `S_CA_SIGNING_KEY`/`CAP_PFX` routing. Let `GOLDEN-CERT` consume the produced
   bundle while preserving its standalone `--ca-pfx-file` path. Prove the capability
   handoff and public-receipt redaction in a deterministic two-edge test.
4. Use the installed `purplesploit validate run` route in the owned lab for a live
   backup and cleanup proof. Then run a CLI chain to certificate authentication where
   the target is actually susceptible. Mark the recipe verified and update the exact
   mind-map item claims only after those checks pass.
5. Merge the reviewed PR only after the supported Python matrix and quality jobs pass.

## Acceptance conditions

- The CLI needs no lab-specific constants. Its required scope is visible before action.
- The remote fixed-name service and files are absent before and after the run.
- No PFX bytes, credential values, local key path, or CA-side backup path enter a
  receipt, report, test fixture, or logged argv.
- A downstream edge receives the PFX only from the typed capability produced by a
  completed, clean backup. It cannot silently substitute the starting identity.
- An operator can run the backup and the chained certificate step through documented
  `purplesploit validate` commands, without invoking internal engine classes.

## Remaining ADCS work after this slice

ESC14 explicit certificate mapping remains unimplemented. The ADCS item ledger also
contains command variants and concepts that require exact item-by-item review; no
category-wide completion claim follows from this CA-key slice.
