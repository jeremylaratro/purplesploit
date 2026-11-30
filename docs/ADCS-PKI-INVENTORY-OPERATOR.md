# Forest PKI object inventory

`adcs-pki-inventory` is a read-only operator command. It reads the selected
DC's RootDSE for the forest Configuration naming context, then searches only
the `CN=Public Key Services,CN=Services` subtree with the selected identity.
The result lists observed object DNs, names, and CA DNS names; it does not
request a certificate or change AD.

```sh
purplesploit validate adcs-pki-inventory \
  --domain example.test --dc-ip dc.example.test \
  --as-cred analyst@example.test --output ./engagement
```

Use the same private output directory that holds the selected credential.
The command prints JSON and saves `adcs-pki-inventory.json`. A successful read
returns `status: complete`; missing credentials, unreadable RootDSE, a tool
failure, or an incomplete PKI response returns `status: inconclusive` and exit
code 2. `--user` with `--password` or `--hash` is also accepted.

The command requires Kali's `ldapsearch` and `nxc`. It does not claim a
complete `objectClass` or `certificateTemplates` list: NetExec's custom query
output may show only the first value of a multivalued attribute. Use
`adcs-inventory` for the separate CA and template view. An object appearing
here is an observation, not a writable ESC5 finding or an enrollment grant.
