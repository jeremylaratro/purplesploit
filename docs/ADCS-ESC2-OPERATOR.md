# ESC2 through the operator CLI

`autopwn --execute` can select an ESC2 template from Certipy's read-only CA
scan, choose a DA target from the current BloodHound graph, run the existing
ESC2 request/PKINIT/access recipe, and rescan under the gained credential.
The CA and template are observed at runtime; they are not environment defaults.

For a credentialed start:

```sh
purplesploit-validate autopwn --execute --yes --allow-destructive \
  --domain <domain> --dc-ip <dc-ip> --user <operator> \
  --scope <dc-ip>,<ca-ip> --scope-domain <domain> \
  --bloodhound-rescan --output <run-dir>
```

Supply the credential through the normal CLI option or `--as-cred`. Add
`--prefer-technique ADCS-ESC2` to order ESC2 ahead of other eligible routes.
The interactive risk acceptance remains active; `--dangerous` is the explicit
unattended acceptance flag. A different ticket-backed proof host can be chosen
with `--param ADCS-ESC2.target_host=<host>` inside the fence.

For an NFS secret-search start, omit the user credential, include the NFS host
in the fence, and add `--share-protocol nfs`. The same command can recover a
credential, rescan, and then run ESC2 when the observed path makes sense.
