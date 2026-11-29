# ESC2 observed-template candidate projection — 29 Nov 2026

## Operator outcome

An operator supplies a low-privilege identity, DC, scope fence, and
`--bloodhound-rescan`. The engine reads Certipy's vulnerable-template output,
binds a published ESC2 template to its exact CA host, chooses a graph-confirmed
DA principal, executes the existing ESC2 request/PKINIT/access recipe, and
rescans under the recovered identity. No lab CA or template name is embedded
in runtime code.

## Executable pieces

1. Generalize the strict ESC1 template/CA parser to accept a requested ESC
   marker while preserving the existing ESC1 behavior and tests.
2. Project ESC2 through the same in-fence, complete-selector, lockout-aware
   candidate logic. Add it to DA ranking and the normal autopwn discovery loop.
3. Test marker isolation, issuer binding, missing CA DNS, scope rejection, and
   operator overrides with neutral fixtures. Reject duplicate CA names.
4. Run the installed operator CLI in the owned lab and independently score
   any issued proof receipts. Check cleanup and public outputs before merging.

## Decision tree

- No exact ESC2 marker in a template block or no matching issuer CA DNS: no
  ESC2 candidate.
- CA or proof host outside the explicit fence: no candidate.
- Graph target is disabled: do not select it. Unknown lockout state remains a
  fallback behind known active accounts.
- A failed request, PKINIT, access proof, or cleanup does not produce a
  successful chained identity.

## Unverified assumptions

- The current Certipy `find -vulnerable -stdout` output keeps ESC2 markers
  within each template block. A live read confirmed this format for the owned
  lab; tests must keep the parser bound to its template and issuing CA.
- The existing ESC2 executor can issue and use a certificate through the
  automatically selected CA/template without an operator-supplied selector.

## Verification outcome

The installed operator CLI selected the observed ESC2 template and reached
DA through DCSYNC with no technique-specific selectors. A second run began
without credentials, recovered a staged credential from an NFS export,
rescanned BloodHound, and followed `SHARE-LOOT → ADCS-ESC2 → DCSYNC` to DA.
The staged fixture was removed and the independent harness proved both AD
receipts in each run.
