# ADCS ESC10 separate-account rewrite

## Operator contract

The scoped credential is account A, with permission to change account B's
`userPrincipalName`. The operator selects account B and one of its private
credential-store entries, then selects a CA, client-authentication template,
and target identity. The module changes B's UPN, enrolls as B, restores B's
original UPN, and proves that the certificate maps to the target over LDAPS
Schannel. A stored B credential must match B's name and domain. No GOAD identity
or host belongs in the product defaults.

## Executable pieces

1. Separate writer and enrollee authentication in the existing ESC10 chassis.
   The current self-account flow must keep its exact behavior and tests.
2. Add `ADCS-ESC10-ACCOUNT-REWRITE` with explicit `account` and
   `account_credential` selectors. Resolve the second credential privately;
   support password, hash, AES key, and selected Kerberos cache without putting
   secret material in previews, receipts, or subprocess errors.
3. Record the original UPN or confirmed absence and a teardown obligation
   before the first write. Require write read-back. Restore and read back before
   Schannel authentication. A failed write, request, mapping, or interruption
   must clean up or report dirty state. Retention keeps only a proved PFX, while
   still restoring B's UPN.
4. Add focused tests for both identities, wrong-store selection, interrupted
   writes, false success markers, absent original UPN, default cleanup, and
   explicit retention. Run the full validation suite and CI.
5. Prove the operator CLI path in the authorized lab with a disposable B
   account and an authorized writer A. Restore the temporary DC mapping
   setting, remove the disposable account, and score the receipt
   with fixture truth. Only then promote the recipe to automatic eligibility
   and claim the exact mind-map rows it covers.

## Boundaries

The new module is the Schannel ESC10 path. ESC9's NoSecurityExtension and
Kerberos weak-mapping cases need separate predicates and proof. The initial
operator route is explicit CLI dispatch; automated discovery requires a
read-only probe that can confirm the A-to-B write right and the DC mapping
posture. A probe that cannot confirm them must report unknown and stay out of
automatic execution.

## Verification status, 30 Nov 2026

Pieces 1–4 are implemented. The full validation suite passes (1,926 tests),
as do Ruff and release certification. Piece 5 ran with administrative writer
A and a disposable B in the owned lab. Default and retained CLI runs both
completed with B's original UPN restored and the fixture removed. The retained
PFX was exported and used again for LDAPS Schannel authentication before
fixture cleanup. The proof harness scores the default CLI receipt `proved`;
with the retained receipt it scores `inconclusive` without the retention flag
and `proved` with the flag and reviewed retention facet. This verifies the
operator path for this fixture. A non-administrative delegated writer and
automatic discovery still need separate proof.
