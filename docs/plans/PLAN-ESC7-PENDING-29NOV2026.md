# ESC7 pending-request operator route — 29 Nov 2026

## Operator contract

An operator starts with a CA officer identity and an AD CS finding, then runs
`purplesploit validate run ADCS-ESC7-PENDING` with the CA, CA host, template,
target identity, and proof host supplied by discovery or CLI parameters. The
same technique must be selectable in `autopwn --execute`; a successful verified
credential feeds the normal private store and next scoped scan. No lab identity
or address is a runtime default.

## Executable pieces

1. Add a pending-request executor: enroll on a template requiring approval,
   retain the request ID and private key, approve through ManageCertificates,
   retrieve the resulting certificate, authenticate with PKINIT, and prove
   ticket-backed access. Register it with discovery and CLI dispatch.
2. Extend interruption recovery to include `.key` files. Require positive
   request, issue, retrieval, authentication, and access predicates; destroy
   all created key material and verify absence before reporting complete.
3. Add neutral fake-tool tests for happy path, failed stages, interruption,
   pre-existing material, and the typed credential handoff. Check that CLI
   selection and autopwn selection use the same registry entry.
4. Run the installed operator CLI in the owned lab when CA rights are actually
   present. Save a secret-free receipt and score it independently in the
   harness. Merge after test and CI review.

## Decision tree

- If enumeration confirms the operator has ManageCertificates, attempt the
  pending route. A ManageCA-only identity first needs an officer-assignment
  route; that is a separate reversible mutation and a separate gate.
- If enrollment gives a pending or denied request ID and writes its key, issue
  and retrieve that exact request. If there is no key or ID, stop and clean up.
- If retrieval supplies a PFX, authenticate and prove access. If any predicate
  fails, report incomplete and clean up.
- If cleanup is unverified, halt autonomous chaining at this route.

## Current lab observation

Read-only Certipy 5.1 enumeration on the owned lab found the CA, but the
configured low-privilege account was absent from both the ManageCa and
ManageCertificates ACLs. The source lab configuration lists an ESC7 fixture;
the running CA did not match it. A temporary officer-only grant was insufficient
for the issue-request RPC in this lab. A temporary manager-plus-officer grant
allowed the installed CLI to complete; both rights were removed and their
absence read back. The stock CA still lacks this low-privilege ESC7 path.

## Unverified assumptions

- Other CAs may permit issue-request with officer rights alone; the owned lab
  required both manager and officer rights in this fixture.
- The operator's scope may contain other CA names and templates. The live proof
  covers the explicit CA and SubCA binding only.
