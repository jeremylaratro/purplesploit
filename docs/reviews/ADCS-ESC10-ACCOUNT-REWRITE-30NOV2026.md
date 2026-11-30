# ADCS ESC10 account rewrite review

## Scope

The operator can select account A as the scoped writer, account B by bare
name, and B's private credential-store entry. A reads and temporarily changes
B's UPN, B requests a certificate, A restores and reads back B's original UPN,
and the certificate must bind as the selected target over LDAPS Schannel.
Default cleanup destroys the PFX. `--retain-access` keeps the proved PFX
privately while still restoring B's UPN.

## Verification

The owned lab fixture used an authorized administrative writer A and a
disposable B. The DC's Schannel UPN mapping setting was temporarily enabled
for the fixture and confirmed absent after each run. The disposable B was
removed and confirmed absent after each run.

Evidence under the research campaign
`plan003-goad-workup-24NOV2026/validation/esc10-account-rewrite-mapping-fixture-20261130`:

- `run-235069`: direct executor proof, default cleanup, harness `proved`.
- `run-15ee5e`: operator CLI proof, default cleanup, harness `proved`.
- `run-84a939`: operator CLI with `--retain-access`; PFX export and second
  Schannel bind succeeded. The corrected harness returns `inconclusive`
  without retention policy and `proved` with `--allow-retained` and a reviewed
  retention facet. The PFX and temporary private stores were removed after
  verification.

The credential selectors for password, NT hash, AES key, and Kerberos cache
are covered by focused tests. All three live receipts report complete proof,
verified UPN restoration, no dirty mutation, and fixture cleanup. The product
validation suite passes 1,926 tests. Ruff and release certification pass. The
full repository test suite requires the project's optional/runtime dependencies
and is covered by CI.

## Limits and next work

The probe does not yet confirm A's write right over B or the DC mapping
posture. It returns unknown and does not enable automatic execution. The
tested writer had administrative write permission; delegated non-admin write
permission needs its own live proof. ESC9, the ESC10 machine-account variant,
and Kerberos mapping remain separate work. The shipped runtime has no fixed
lab account, host, CA, or domain.
