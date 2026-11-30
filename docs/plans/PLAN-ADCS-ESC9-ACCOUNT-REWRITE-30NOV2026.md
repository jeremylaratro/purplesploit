# ESC9 separate-account UPN mapping

## Operator contract

Scoped account A may change account B's UPN. B is selected from the private
credential store and must be eligible to enroll in a client-authentication
template that omits the SID security extension. A temporarily sets B's UPN
to the target, B enrolls, A restores and reads back B's original UPN, and
the certificate must obtain a target-bound PKINIT TGT and ticket-backed SMB
access. The default destroys certificate and ticket material; explicit
retention keeps both in the private store. No lab-specific setting or identity
belongs in product defaults.

## Executable pieces

1. Reuse the ESC10 A/B binding, UPN read/write, and interrupt teardown. Add
   extension points for the certificate condition, proof method, and retained
   material. Existing ESC10 behavior must keep passing unchanged.
2. Add `ADCS-ESC9-ACCOUNT-REWRITE`. Require a certificate without the SID
   security extension and the exact target UPN. Require PKINIT to name the
   target principal, create a cache, and authenticate to the scoped DC with
   that cache. Register ccache cleanup before ticket use. Reveal a recovered
   hash only after target binding is proved.
3. Test correct A/B roles, missing extension, wrong mapped identity, failed
   ticket access, interrupt cleanup, default destruction, and explicit
   retention. Keep secrets out of receipts and previews.
4. Prove the operator CLI path in the owned lab with a disposable B and a
   temporary KDC compatibility fixture. The KDC value's initial absence was
   observed. Delete the value and B, then verify both absent. Score the
   receipt with fixture truth; only then promote the recipe and exact map rows.
5. Run the full validation suite, Ruff, CI, and merge the PR to main.

## Feasibility observation

A direct lab probe under
`plan003-goad-workup-24NOV2026/validation/esc9-upn-compat-fixture-20261130/run-509561`
issued a no-SID-extension certificate for a disposable B, obtained a TGT
for the selected target, and authenticated to SMB with the ticket. B's UPN,
the disposable account, and the temporary KDC value were restored or removed
and verified. This establishes feasibility, not yet operator CLI proof.

## Boundary

This is the compatibility-mode ESC9 UPN path. Existing `ADCS-ESC9` covers the
ESC6 plus ESC9 SAN SID path. Schannel mapping remains ESC10. The read-only
probe must report unknown when it cannot confirm the A-to-B write right and
KDC mapping posture; it must not auto-execute from a template marker alone.

## Verification status

Pieces 1–4 are implemented. Default and retained operator CLI runs passed
the live fixture and deterministic scoring, including verified account and
registry cleanup. Focused tests cover success, no-SID-extension rejection,
wrong identity, failed ticket access, interruption, and retention. The full
validation suite passes 1,937 tests; Ruff and release certification pass.
CI and main merge are the remaining gates for this slice.
The synthetic SHADOW-CREDS-to-ESC9 credential handoff test also passes;
that pair still needs a live chained proof.
