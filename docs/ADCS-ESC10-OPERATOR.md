# ESC10 Schannel proof and access lifecycle

`ADCS-ESC10` uses the scoped account's own certificate request. That account
must be allowed to change its UPN, and the DC must map a
UPN-bearing certificate to the selected target over LDAPS Schannel. The run
records the original UPN, changes it only for enrollment, restores it with an
independent read-back, and then proves the Schannel mapping.

```sh
purplesploit validate run ADCS-ESC10 \
  --domain <domain> --dc-ip <dc-ip> --user <enrolling-user> \
  --password '<private>' --target <ca-host> \
  --param ca=<ca-name> --param template=<client-auth-template> \
  --param impersonate=<target-account> --output <run-dir> --yes
```

The default run destroys the issued PFX after proof. Add `--retain-access` to
store the proved PFX privately while still restoring the account's original
UPN. A failed mapping, failed UPN restoration, or failed private store write
does not retain the PFX. The receipt shows `retained=true` only after success.

```sh
purplesploit validate creds list --output <run-dir>
purplesploit validate creds export <pfx-index> --output <run-dir> \
  --file <new-private-path.pfx>
```

The export creates a new `0600` file and refuses to overwrite an existing
path. The stored PFX can be used with a certificate-aware tool such as
`certipy-ad auth -pfx <new-private-path.pfx> -dc-ip <dc-ip> -ldap-shell
-ldap-scheme ldaps`. The PFX is not accepted by `--as-cred`; that selector
currently accepts password, hash, AES key, or Kerberos cache entries. This
`ADCS-ESC10-ACCOUNT-REWRITE` supports a separate account B. The scoped
credential is account A, which needs permission to read and change B's UPN.
Add B's password, NT hash, AES key, or Kerberos cache to the private store,
then select it with `account_credential`. A changes and restores B's UPN;
B enrolls the certificate. The module requires an independently verified
UPN restoration and an LDAPS Schannel bind as the selected target.

```sh
purplesploit validate creds list --output <run-dir>
purplesploit validate run ADCS-ESC10-ACCOUNT-REWRITE \
  --domain <domain> --dc-ip <dc-ip> --user <account-A> \
  --password '<private>' --target <ca-host> \
  --param ca=<ca-name> --param template=<client-auth-template> \
  --param account=<bare-account-B> --param account_credential=<store-index> \
  --param impersonate=<target-account> --output <run-dir> --yes
```

Default cleanup destroys the issued PFX and restores B's UPN. Add
`--retain-access` to keep the proved PFX privately while restoring B's UPN.
The read-only probe reports unknown until it can confirm A's write right and
the domain controller's mapping posture, so this path currently requires
explicit operator selection. A successful separate-account live proof used a
disposable B and a temporary mapping fixture; the fixture was removed after
each run.

For the computer-account case, set `impersonate` to the target computer's
bare SAM name, including its trailing `$`. Quote the parameter so the shell
passes `$` literally:

```sh
  --param 'impersonate=<computer-SAM$>'
```

The target computer normally has no UPN of its own. The module requires
Schannel to map the issued certificate to that exact computer account after
B's original UPN has been restored. This case passed an operator CLI proof
with a disposable B; the temporary mapping fixture and B were removed.
