# ESC10 computer-account mapping slice

## Decision tree

1. Confirm that the existing separate-account executor accepts a target SAM
   ending in `$`, enrolls B, restores B's UPN, and requires a Schannel bind
   to that exact computer account. If any step fails, repair the executor
   before claiming coverage.
2. Use the operator CLI with a disposable B in the owned lab. Temporarily
   enable the Schannel UPN mapping fixture only after confirming its baseline
   is absent. Always remove the fixture and B, then verify both are absent.
3. Score the receipt against fixture truth. Claim the machine-target mind-map
   row only if the scorer returns `proved` and rollback is verified.
4. Add a focused machine-SAM test, update the exact coverage rows and operator
   instructions, run the full validation suite and CI, and merge to main.

## Scope

The target name is operator supplied. No lab host, domain, CA, account, or
credential enters shipped runtime. This is ESC10 Schannel UPN mapping. It does
not establish ESC9 PKINIT, certificate use on a different service, or automatic
discovery of the Schannel registry posture.

## Result

The operator CLI run completed and the fixture was removed. A reviewed
fixture-truth facet scored the receipt `proved`. The focused machine-SAM
test and full validation suite (1,927 tests) pass. Ruff and release
certification pass; CI is pending.
