# ADCS success boundary for operator chaining

## Outcome

An ADCS executor reports `complete` only after its terminal identity proof
succeeds and applied mutations have verified cleanup. The exception is a
composed relay front: cleanup is deliberately deferred to the chain engine,
so that front may be complete after PKINIT succeeds while its teardown
obligation remains live. The chain must verify teardown before it reports a
clean result or proceeds to another identity.

## Pieces and gates

1. Audit ESC1, shared certificate requests (ESC2/3/6/9/13/15/16), ESC4/7,
   ESC10, and relay ESC8/11 for the receipt `complete` predicate. Keep the
   terminal fact as the actual proof and preserve private credentials for
   operator inspection on incomplete runs.
2. Require terminal proof and `rollback.verified` for standalone runs. For
   composed relay fronts require a successful PKINIT and a registered teardown
   obligation; leave the engine's existing deferred cleanup gate intact.
3. Add negative tests for auth failure, failed ticket-backed access, dirty
   cleanup, and failed Schannel mapping. Verify no new scan identity follows
   an incomplete edge through the operator-facing autopwn path.
4. Run the validation/capability suite and the PR matrix, then merge.

This corrects the contract that feeds every compatible successor. It does not
make an incompatible technique pair chainable or expand ESC14 beyond Scenario A.
