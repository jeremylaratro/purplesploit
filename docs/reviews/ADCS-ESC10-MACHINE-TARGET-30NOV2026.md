# ESC10 computer-account mapping review

The existing `ADCS-ESC10-ACCOUNT-REWRITE` module accepts an operator-selected
computer SAM name ending in `$` as the target. Account A still changes and
restores disposable account B's UPN; B requests the certificate; LDAPS
Schannel must bind as the selected computer account after restoration.

The owned lab operator CLI run is recorded under the research campaign
`plan003-goad-workup-24NOV2026/validation/esc10-machine-target-fixture-20261130/run-199567`.
Its receipt reports `complete=true`, a positive `cert_issued_and_used`
terminal fact naming the computer account, `rollback.performed=true`,
`rollback.verified=true`, and `dirty=false`. The fixture cleanup record
confirms the disposable B was removed and absent and the temporary Schannel
mapping registry value was absent again. The proof harness scored the receipt
`proved` with one proved and zero inconclusive results.

The test fixture now covers the trailing `$` through request, certificate
identity, mapped Schannel principal, and cleanup. The coverage ledger claims
only ESC10 Case 1, ESC10 Case 2, and the DC machine-UPN update command as
implemented. It leaves ESC9 Kerberos mapping and the combined case titles
partial. No lab identity, host, CA, or domain was added to runtime code.
