# ESC14 Scenario B through `purplesploit validate`

Use this module when a user target already has an `X509:<RFC822>` value in
`altSecurityIdentities`, the current account can change its own `mail`
attribute, and the chosen template issues a client-auth certificate with the
directory email SAN and no SID extension or UPN SAN. The engine selects the
only mapped email; supply `mapping_email` if the target has several RFC822
mappings. The target mapping is never changed.

```sh
purplesploit validate run ADCS-ESC14-B \
  --domain example.test --dc-ip 198.51.100.10 \
  --user victim --password '<private>' \
  --target 198.51.100.20 \
  --param 'ca=Example-CA' \
  --param 'template=EmailNoSID' \
  --param 'target_account=mapped-user' \
  --param 'reauth_target=198.51.100.10' \
  --output ./validation-run --yes
```

The run reads the target mapping and current account's prior mail, temporarily
sets mail to the mapped email, checks the issued certificate, obtains a target
ticket, verifies a separate cache-backed login, restores mail, and destroys
loose bearer files. A failed or unverified restore stops the chain. Add
`--retain-access` to keep the proved PFX and ticket in the private credential
store after mail has been restored. The operator can then use the ordinary
`creds list` and `--as-cred` workflow for a later scan or technique.

This is a conditional weak-mapping scenario. Updated DCs in full enforcement
reject weak RFC822 mappings, so a negative result on such a DC is expected.
The module does not change the KDC setting or certificate template.
See [Microsoft's mapping and enforcement reference](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).
