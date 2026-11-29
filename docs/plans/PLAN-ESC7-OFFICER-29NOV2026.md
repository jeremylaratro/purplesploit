# ESC7 officer assignment and pending approval — 29 Nov 2026

## Operator outcome

An operator who already has ManageCA on a discovered CA selects one CLI
technique. The engine confirms the account lacks a direct officer role, grants
that role to the same account, confirms it by an independent CA ACL read,
executes the existing pending-request approval route, removes the role, and
reads back its absence. A verified certificate identity can then enter the
normal private credential store and autopwn rescan. The CA name, hosts,
template, account, and target principal all come from discovery or CLI input.

## Executable pieces

1. Add a finding-bound CA-role readback parser and an ESC7 officer variant of
   the pending executor. Register it in the same CLI, discovery, and autopwn
   registries as the other ADCS variants.
2. Register teardown before the role write. On any failed predicate or
   interruption, remove only the role this run added and verify its absence.
   Keep the pending request's key-material recovery in the same obligation.
3. Test neutral CA names and domains, pre-existing rights, ambiguous reads,
   failed writes, interruption, full success, and typed credential handoff.
4. Exercise the installed CLI in the owned lab with a temporary ManageCA
   fixture if its stock ACL still lacks that right. Preserve public receipts
   and a secret-free CA ACL cleanup readback; remove the fixture. Score the
   receipt against the harness truth, then merge after CI.

## Decision tree

- If the CA ACL cannot be bound unambiguously to the selected CA and account,
  stop before the write.
- If the officer right is already present, use `ADCS-ESC7-PENDING` directly;
  this route must not remove an existing grant.
- If the write or independent readback fails, attempt the registered teardown
  and report the run incomplete. An unverified teardown halts chaining.
- If the officer right is confirmed, run the pending approval path. Regardless
  of its outcome, remove and independently check the temporary role.

## Unverified assumptions

- Certipy 5.1's CA `find -stdout` role listing is stable enough to parse for
  an exact CA and principal; neutral fixtures and a live read will test this.
- The configured low-privilege lab identity can exercise ManageCA after the
  temporary lab fixture is applied. The stock running CA presently does not
  grant it that right.
- CA issuance records persist after local cleanup and require a separate
  revocation decision; this route will continue to report that advisory.
