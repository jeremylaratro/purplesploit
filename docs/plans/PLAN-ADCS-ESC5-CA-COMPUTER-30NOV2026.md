# ESC5 CA computer object route

## Boundary

ESC5 includes a CA server's AD computer object as well as Public Key Services
objects. The existing `ADCS-ESC5` module proves ACL control only under Public
Key Services. This slice adds a separate CA-computer operator route. It does
not claim RPC/DCOM control or a downstream CA compromise.

## Pieces and gates

1. Read the forest's published Enrollment Services CA objects. Require an exact
   DNS host and either one CA on that host or an explicit CA name; fail on
   ambiguity or mismatch.
2. Query one computer object by exact `dNSHostName` in the selected domain.
   Require computer class, machine sAMAccountName, stable GUID, and DN within
   that domain. Do not derive a computer DN from a DNS label.
3. Reuse ESC5's baseline DACL, new GenericAll ACE readback, verified default
   removal, and explicit retained/composed obligation. A live grant is never
   inferred from a command exit alone.
4. Expose an exact CA-host `ControlGrant` for a compatible successor. The
   successor must still independently confirm its own ACL prerequisite.
5. Test mismatched CA/computer identity, missing rights, wrong trustee,
   failed write/readback, dirty rollback, retention, and target binding. Run
   the ordinary CLI in a disposable owned-lab fixture and independently read
   back the CA computer DACL after cleanup.

Only flip this route's `verified_recipe` after live CLI proof and cleanup.
The ESC5 concept row stays partial until the RPC/DCOM branch is covered.
