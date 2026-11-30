# ESC14 C/D: existing subject mappings through a computer identity

The [ESC14 research](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
describes two weak subject mapping variants: issuer+subject (C) and subject-only
(D). A computer account whose `dNSHostName` is writable can request a
certificate with that DNS value as subject CN. The target's existing mapping
then identifies the target account. [Microsoft classifies these mappings as
weak](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pkca/95c6f0e3-3565-41d7-80ed-2333c4c5e107),
so an enforcing KDC may reject them.

## Executable pieces

1. In the owned lab, use disposable computer and target accounts. Snapshot the
   template and KDC settings; temporarily permit computer enrollment and weak
   mapping only in the fixture. Prove that a no-SID certificate with the mapped
   subject authenticates both a C and D target, then restore and verify all
   fixture changes.
2. Add separate `ADCS-ESC14-C` and `ADCS-ESC14-D` operator modules. They read a
   pre-existing target mapping and the current computer's exact DNS baseline,
   then register teardown and authorize a temporary DNS edit. They never edit
   the target mapping, template, CA, or KDC.
3. Verify the issued PFX has a private key, client authentication, exact mapped
   subject and, for C, exact issuer in AD's forward RDN order. Reject UPN/SID
   identifiers that could authenticate through a different path. Require the
   target TGT and a second cache-backed target login.
4. Restore the exact prior DNS value and destroy loose bearer files on success,
   failure, or interrupt. Emit a typed target ticket only after verified proof
   and rollback. Allow `--retain-access` to keep both proved bearer forms in
   the private store after DNS restoration.
5. Test wrong mapping/certificate/target, concurrent edits, interruption,
   retention, and the automatic target-rescan handoff. Run the installed CLI in
   the fixture, independently score receipts, and merge only after CI passes.

The user `cn`/`name` rename route is a distinct ESC14 C/D variant and remains
outside this tranche. Exact `adcs/6/14` coverage stays partial.
