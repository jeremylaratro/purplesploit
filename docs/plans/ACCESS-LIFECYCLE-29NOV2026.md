# Operator access lifecycle — 29 Nov 2026

## Decision

Expose `cleanup` (default) and `retain` as an explicit operator choice in the
CLI and, later, the TUI. The choice applies to successfully proved access.
An unsuccessful step or interrupt still attempts its registered cleanup.

`cleanup` means the current verified rollback contract. Recovered independent
credentials may still be saved in the private credential store; the report
must distinguish those from a retained certificate, ticket, or AD change.
`retain` means the operator deliberately keeps a proven access path for later
manual or automatic use. A receipt must say `retained`, never `rollback
verified`. The report must name the public technique/target and show where the
private credential can be selected. It must not include the credential value,
bearer file, or secret path.

## Execution pieces

1. **Contract and CLI.** Add an explicit access-lifecycle setting, a public
   retained state in receipts and reports, and a fail-closed capability check.
   The dry plan remains read-only. A technique without a retention adapter
   cannot run in `retain` mode and must state that before its first mutation.
2. **Bearer credential adapters.** Let ADCS request techniques save a proved
   PFX/TGT privately in the credential store and mark source files private.
   Preserve the existing cleanup mode. A retained ticket must be usable by
   `creds list`, `--as-cred`, and the next automated scan; a hash for the same
   account is not a substitute for certificate-linked group rights.
3. **AD object adapters.** Inventory every reversible writer (template/CA
   settings, ACLs, group membership, delegation, GPO, shadow credentials).
   Each adapter records exactly what it left in place. Failed writes and
   unproved outcomes still trigger verified rollback. Irreversible password
   changes are reported as such, rather than pretending cleanup is possible.
4. **Engine and scoring.** Distinguish `cleaned`, `retained`, and `dirty` when
   deciding whether the next hop may run. Admit intentional retention only
   under the explicit operator policy. Extend the independent proof scorer to
   recognize the retained contract while preserving its default rollback
   guard for ordinary runs.
5. **Operator proof.** Exercise both modes through the installed CLI in the
   owned lab. Show a two-hop retained path and a later invocation using the
   private retained credential. Check public evidence for secrets and verify
   source files and the private store can be cleared deliberately.

## Acceptance checks

- Without the new option, existing recipes and verified rollback behavior are
  unchanged.
- `retain` never turns a failed proof or interrupt into a completed receipt.
- Every completed mutating receipt states exactly one of `cleaned` or
  `retained`; a dirty state halts automatic execution.
- The next hop consumes the retained capability itself, including when it has
  the same principal name as the starting account.
- Unsupported retention fails before a write; no silent fallback to cleanup
  or an unverified mutation.
- Runtime code has no lab-specific hosts, accounts, domains, templates, or
  credentials.

## Unverified assumptions

- The installed Certipy version's saved ticket can be re-used after the
  request process ends; prove this with a later CLI invocation.
- The current BloodHound collector and DCSYNC adapters can consume a stored
  Kerberos cache for the same account with issuance-policy group rights;
  inspect and test these paths before enabling ESC13 auto selection.
- Some AD object writers may need a persistent control grant rather than a
  login credential. Those adapters require their own typed capability and
  cannot be covered by the bearer adapter alone.
