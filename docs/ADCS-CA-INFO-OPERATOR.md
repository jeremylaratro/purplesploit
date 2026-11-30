# Published CA information

`adcs-ca-info` is a read-only operator command. It reads the selected DC's
RootDSE for the actual forest Configuration naming context, then queries
Enrollment Services CA objects with the selected identity. It reports each CA's
directory name, DNS host, numeric flags, and complete published-template list
as returned by LDAP. It does not issue a certificate or change AD.

```sh
purplesploit validate adcs-ca-info \
  --domain example.test --dc-ip dc.example.test \
  --as-cred analyst@example.test --output ./engagement
```

The command prints JSON and saves `adcs-ca-info.json` in the private engagement
directory. `--user` with `--password` or `--hash` is also accepted. A successful
read returns `status: complete`; an unreadable RootDSE, credential failure,
invalid directory response, or output error returns `status: inconclusive` and
exit code 2. The report never contains the supplied secret.

`ldapsearch` and `bloodyAD` must be installed. This command answers the map's
"Display CA information" concept through a native operator module. It does not
claim the separate Certutil or Certify command forms, effective CA permissions,
enrollment availability, or a vulnerable template. Use `adcs-inventory` for
Certipy's separate CA/template assessment and `adcs-pki-inventory` for the
broader Public Key Services object tree.
