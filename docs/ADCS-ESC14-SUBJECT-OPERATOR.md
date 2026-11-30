# ESC14 C/D subject mapping through `purplesploit validate`

Use `ADCS-ESC14-C` for an existing `X509:<I>issuer<S>subject` target mapping,
or `ADCS-ESC14-D` for an existing `X509:<S>subject` mapping. The current
credential must belong to a computer account that can edit its own
`dNSHostName` and enroll in a no-SID client-auth template whose subject CN
comes from that attribute. The mapped subject must be a single `CN=` with a
DNS-safe name. If the target has several matching mappings, select one with
`--param 'mapping_subject=CN=selected-name'`.

```sh
purplesploit validate run ADCS-ESC14-C \
  --domain example.test --dc-ip 198.51.100.10 \
  --user 'victim-computer$' --password '<private>' \
  --target 198.51.100.20 \
  --param 'ca=Example-CA' \
  --param 'template=ComputerNoSID' \
  --param 'target_account=mapped-user' \
  --param 'reauth_target=198.51.100.10' \
  --output ./validation-run --yes
```

Change the technique to `ADCS-ESC14-D` for subject-only mapping. The command
reads the existing target mapping, changes the current computer's DNS name,
checks the issued certificate, obtains a target ticket, proves cache-backed
SMB access, then restores the exact DNS baseline. An unverified restore halts
composition. The target mapping is never changed.

Add `--retain-access` to privately store the proved PFX and ticket after DNS
restoration; otherwise the engine keeps only the typed ticket handoff needed
for the immediate chain. The operator can use `creds list` and `--as-cred`
after a retained run. This module does not change template or KDC policy.

These mappings are weak and can be rejected by an enforcing DC. See
[Microsoft's certificate mapping guidance](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).
For a user account that can rename its own CN, use the separate
[ESC14 user route](ADCS-ESC14-USER-SUBJECT-OPERATOR.md). Its preflight and
rollback bind the exact user GUID, parent DN, CN and name.
