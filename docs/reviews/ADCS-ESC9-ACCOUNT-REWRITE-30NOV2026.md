# ESC9 separate-account rewrite review

## Evidence

The owned-lab compatibility fixture is under the research campaign
`plan003-goad-workup-24NOV2026/validation/esc9-account-rewrite-compat-fixture-20261130`.
The operator CLI default run `run-c45767` used a disposable B, an ESC9
NoSecurityExtension template, and a temporary KDC compatibility setting. It
completed target-bound PKINIT and ticket-backed SMB proof. The receipt reports
`complete=true`, `rollback.performed=true`, `rollback.verified=true`, and
`dirty=false`; fixture cleanup confirms B and the registry value absent.
The deterministic proof harness scored it `proved` (1/1).

The `--retain-access` CLI run `run-1ed58a` completed the same proof while
retaining the PFX and ticket. The PFX was exported and authenticated again
through PKINIT as the target. The harness scored its retained receipt
`inconclusive` without retention policy and `proved` with `--allow-retained`
and a reviewed retention facet. B, the temporary KDC value, exported PFX,
ticket files, and private fixture store were removed afterward.

The existing `SHADOW-CREDS` module already runs the exact Certipy shadow
auto command with a selected target account and produces a credential.
`ADCS-ESC9-ACCOUNT-REWRITE` accepts that credential's type through its
private selector; the live fixture used a B password. A synthetic two-hop test
executes `SHADOW-CREDS`, stores its typed B hash, selects that hash in the ESC9
module, and verifies that ESC9 emits the target's typed hash for another hop.
A direct live SHADOW-CREDS-to-ESC9 chain remains to be proved.

## Scope and limits

This is ESC9 UPN mapping through Kerberos PKINIT in compatibility mode. The
existing `ADCS-ESC9` covers the distinct ESC6 plus ESC9 SAN SID path. ESC10
Schannel mapping remains a separate module. The read-only probe is unknown
for A-to-B write rights and KDC mapping posture, so this path is operator
selected rather than automatically executed. No fixed lab principal, host,
domain, CA, or template is present in runtime defaults.

The certificate remains in the CA database after the private PFX and ticket
are destroyed; the receipt emits the serial for CA-side revocation follow-up.

## Technical sources

- [Certipy ESC9 documentation](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [SpecterOps ADCS attack paths, part 3](https://specterops.io/blog/2024/09/11/adcs-attack-paths-in-bloodhound-part-3/)
