# ESC7 officer candidate projection — 29 Nov 2026

## Operator outcome

With a low-privilege identity, an in-scope CA, and a DA graph, one `autopwn
--execute` invocation can discover a direct ManageCA grant, choose a published
pending-request template, use the existing `ADCS-ESC7-OFFICER` CLI executor,
and rescan under the recovered identity. CA, host, account, template, and
target principal are observed or supplied at runtime.

## Executable pieces

1. Parse the exact CA and published template blocks from one read-only Certipy
   `find -stdout` result. Reject duplicate or ambiguous CA identity, missing
   DNS, unreadable role lists, a pre-existing officer grant, and a template not
   published by the selected CA.
2. Project only in-fence, selector-complete candidates for DA principals in the
   imported graph. Let the existing eligibility and rollback gates decide
   whether to execute. Keep raw tool output and private authentication data out
   of public reports.
3. Test neutral CA/domain fixtures, multiple CAs, scope rejection, no direct
   ManageCA, existing officer, missing template, and operator overrides.
4. Exercise the installed operator CLI in the owned lab with a temporary
   ManageCA fixture. Remove that fixture and check CA ACL absence, score the
   receipt independently, and merge only after checks pass.
5. Make BloodHound rescan accept an ordinary DC IP by reading that fenced DC's
   LDAP banner, deriving its FQDN only when the banner names the operator's
   domain, and requiring that FQDN inside the declared fence.

## Decision tree

- If the CA or published template cannot be bound unambiguously, do not project.
- If direct ManageCA is absent or the account already has officer rights, do
  not project this route.
- If the CA, DC, or ticket-backed proof host falls outside the operator fence,
  do not project.
- If the projected execution cannot verify role and key cleanup, halt chaining.

## Unverified assumptions

- The read-only Certipy output exposes all of the fields above consistently
  across target environments. The parser must fail closed when a field differs.
- A published `SubCA` template can enter the pending approval path; a different
  environment may need an operator-selected template.
- The live fixture should prove the autopwn candidate and rescan path without
  assuming the stock CA grants ManageCA.

## Verification outcome

The first live run made no ADCS attempt because BloodHound.py rejected a DC
IP where it requires an FQDN. The collector now derives the FQDN from the
fenced DC's read-only LDAP banner. The second live run executed the selected
ESC7 officer route, verified rollback, rescanned under the gained identity,
and reached DA through DCSYNC. Independent scoring proved both receipts.
