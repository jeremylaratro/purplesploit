# ESC9 account rewrite operator path

Use `ADCS-ESC9-ACCOUNT-REWRITE` when scoped account A can change account B's
UPN, B has a private credential-store entry, B can enroll in a client-auth
template with `NoSecurityExtension`, and the target DC accepts weak Kerberos
certificate mapping. The operator supplies all account, CA, template, and
target selectors. The module changes B's UPN only long enough to enroll,
restores and reads back the original value, then requires target-bound PKINIT
and ticket-backed SMB access to the scoped DC.

```sh
purplesploit validate creds list --output <run-dir>
purplesploit validate run ADCS-ESC9-ACCOUNT-REWRITE \
  --domain <domain> --dc-ip <dc-ip> --user <account-A> \
  --password '<private>' --target <ca-host> \
  --param ca=<ca-name> --param template=<NoSecurityExtension-template> \
  --param account=<bare-account-B> --param account_credential=<store-index> \
  --param impersonate=<target-account> --output <run-dir> --yes
```

The default run destroys the PFX and ticket after proof. Add `--retain-access`
to keep both in the private credential store while still restoring B's UPN.
The retained ticket is eligible for a later `--as-cred` selection. The receipt
contains the proof and rollback status without credential material.

The read-only probe reports unknown unless both A's right over B and the
DC's mapping posture can be confirmed. Explicit operator selection is
therefore required for this path. A live owned-lab CLI run passed with a
disposable B and temporary KDC compatibility fixture; the account and
fixture were removed after proof. The existing `ADCS-ESC9` module covers the
separate ESC6 plus ESC9 SAN SID path.
