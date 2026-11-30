# ESC14 C/D user subject mapping

Use `ADCS-ESC14-C-USER` for an existing `X509:<I>issuer<S>subject` mapping on
the target, or `ADCS-ESC14-D-USER` for `X509:<S>subject`. The current credential
must belong to a user who can rename its own directory CN. The user must be
able to enroll in a client-auth template whose certificate subject CN follows
the directory CN and omits SID and UPN identifiers. The target mapping, CA,
template, and KDC are read-only inputs to the operator module.

```sh
purplesploit validate run ADCS-ESC14-D-USER \
  --domain example.test --dc-ip 198.51.100.10 \
  --as-cred victim@example.test --target 198.51.100.20 \
  --param 'ca=Example-CA' --param 'template=UserNoSID' \
  --param 'target_account=mapped-user' \
  --param 'reauth_target=198.51.100.10' \
  --output ./validation-run --yes
```

The command reads the existing mapping, temporarily renames the current user
with LDAP ModifyDN, verifies CN/name/DN/GUID, and requests a certificate. It
requires target PKINIT and a separate ticket-backed SMB login. It then restores
the exact original user DN and verifies its GUID, CN, and name. A foreign change
or unreadable rollback leaves the result dirty and stops composition.

Default mode cleans up the rename and loose bearer files while handing a typed
ticket to the current chain. `--retain-access` restores the rename and stores
the proved PFX and ticket privately for later operator use. `creds list` shows
only metadata; `--as-cred` selects the retained ticket. The [owned-lab review](reviews/ADCS-ESC14-USER-SUBJECT-LIVE-30NOV2026.md)
records C and D CLI proof, independent directory readback, and a fresh login
using the retained ticket.

Weak certificate mapping depends on domain policy. A modern enforcing DC may
reject a validly issued certificate; the executor then reports an incomplete
run after verified rename rollback. See [Microsoft's mapping guidance](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).
