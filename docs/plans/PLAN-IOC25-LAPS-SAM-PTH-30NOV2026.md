# IOC25 three-hop local credential path

Status: pieces 1–4 passed, including an independently scored three-receipt
live proof and verified cleanup. See
`docs/reviews/IOC25-LAPS-SAM-PTH-THREE-HOP-LIVE-30NOV2026.md`.

The proved LAPS → SAM-DUMP pair leaves a host-local RID-500 NT hash in the
private store. The next compatible consumer is PASS-THE-HASH, which must use
that hash on the same member, retain its local account realm for the login
predicate, and keep the engagement AD domain in the receipt target.

## Executable pieces

1. Preserve the local account realm separately from the AD engagement domain
   when `--as-cred` selects a host-local entry. Require a nonempty realm and
   host binding; legacy domain entries keep their behavior.
2. Teach PASS-THE-HASH to accept a selected local NT hash only for the bound
   host. Wrong-host requests return a fixed incomplete receipt with no tool
   call; domain credentials keep their existing auth mode.
3. Let local-only discovery probe PASS-THE-HASH on the bound host when the
   selected credential is an NT hash. It must never run LDAP recon or other
   member-host probes with that credential.
4. Prove three separate ordinary CLI commands on a disposable local admin:
   LAPS → SAM-DUMP → PASS-THE-HASH. Independently score all three receipts,
   verify every stored handoff, and read back cleanup of the directory
   attribute, group membership, account, and private store.

The proof is one compatible three-hop route. Four-hop coverage and the full
IOC25 interchangeability matrix remain separate gates. Lab identifiers and
fixture secrets stay in research evidence, never product runtime.
