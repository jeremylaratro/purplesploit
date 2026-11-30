# ESC5 CA-computer control to host-access handoff

Status: **proved for one owned-lab CA host**. See
`docs/reviews/ADCS-ESC5-CA-COMPUTER-RBCD-HANDOFF-LIVE-30NOV2026.md`.

## Claim boundary

The published CA-computer route can retain a verified GenericAll grant. A
separate, already registered `GENERIC-ALL` RBCD pivot should consume that grant
under the same operator identity and prove ticket-backed access to the CA
host. This would prove one compatible two-technique handoff in an owned lab,
not every ESC5 branch or every CA-host configuration.

## Execution pieces

1. Require target access and verified rollback before an RBCD executor reports
   `complete`. A ticket file alone and an attempted rollback are insufficient.
   Test both a denied target login and an unverified rollback.
2. Create a disposable source account with WriteDACL only over the exact
   published CA computer. Use ordinary CLI `ADCS-ESC5-CA-COMPUTER
   --retain-access` to grant that account GenericAll; independently read the
   DACL before using the grant.
3. Under that same account, run ordinary CLI `GENERIC-ALL` with its RBCD pivot
   against the published CA DNS host. Require the ticket-backed host login,
   verified RBCD teardown, and an independent post-run read of the RBCD
   attribute and temporary computer account.
4. Remove the retained GenericAll grant and the source fixture. Require the
   original CA-computer security descriptor and RBCD attribute to match their
   baselines. Record only redacted public receipts and exact evidence hashes.

## Stop conditions

An ambiguous CA publication, failed host/computer binding, missing source
right, failed target login, dirty rollback, or changed baseline stops the
proof. Do not infer RPC/DCOM service control from the computer-object grant.
