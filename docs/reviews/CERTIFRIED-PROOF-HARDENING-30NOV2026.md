# CERTIFRIED proof predicate hardening

The prior owned-lab run issued a Machine certificate but PKINIT failed. The
existing composed and standalone completion expressions still counted an
attempted authentication as complete. The old output predicate also matched
unnamed success words without checking which machine identity Certipy used.

The executor now requires a clean Certipy exit and a positive `Got hash for`
marker naming the selected DC machine account. A hash for the newly created
computer, a failed exit with success-looking text, or a PKINIT failure leaves
the terminal fact false and the receipt incomplete. Standalone completion
also requires verified rollback. A composed failure still carries its teardown
obligation, while no DC TGT capability is produced. A composed DC TGT is
threaded only from a real cache file inside the run directory. The raw issued
PFX is identified as the new computer until the mapped identity is proved.

The validation suite covers these cases and the recovery-time secret channel:
1,999 passed. This change improves proof accuracy; it does not change
`verified_recipe=False`. The lab's earlier inconclusive outcome remains open
until an independent positive PKINIT and cleanup check are obtained on a
vulnerable fixture.
