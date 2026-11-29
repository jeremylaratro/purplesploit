# ESC4 operator autopwn selection — 29 Nov 2026

## Decision tree

1. Under the current credential, read Certipy's vulnerable CA/template view.
   If a template lacks an explicit ESC4 marker or a uniquely identified
   issuing CA DNS host, do not project it.
2. Bind only a published, in-fence template/CA pair and a DA principal from
   the current BloodHound graph. Respect operator selectors only when they
   match the observation; never invent a lab template or account.
3. Let the existing ESC4 executor snapshot the original template, apply a
   temporary ESC1-style configuration, request and use the certificate, then
   restore and compare a fresh snapshot. An unverified restore halts autopwn.
4. Rescan under a proved gained identity, then run a separate DA proof edge.
   Use the normal operator `autopwn --execute` command, with an explicit fence
   and two-hop budget for the live proof.

## Unverified assumptions and controls

- The current Certipy vulnerable view uses an `ESC4 :` field inside the
  writable template block. A live read showed that marker for one
  low-privilege lab account; parser tests cover lookalike names and missing
  issuer DNS.
- The stock lab template can be restored after the temporary write. The
  existing executor's snapshot equality/read-back is the authority; no
  success claim is made if rollback is unverified.
- The map's ESC4 privilege concept may be claimed after live proof. Older
  Certipy `-save-old`/`-configuration` command spellings remain separate
  unmapped alternatives until their exact operator paths are implemented.

## Gates

- No runtime lab name, domain, host, account, or template literals.
- Operator CLI selects the pair without ESC4-specific selectors, proves an
  identity hop, rescans, and reaches DA within the explicit budget.
- Original template is independently restored; key material and private
  credential store are cleared, and public artifacts contain no lab secrets.
- Unit validation, CI, live proof, PR merge, installed CLI/main parity.
