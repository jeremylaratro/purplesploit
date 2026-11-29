# Autopwn from the operator CLI

Run a fenced dry plan with the low-privilege account you already have:

```sh
purplesploit-validate autopwn --domain <domain> --dc-ip <dc-ip> \
  --user <user> --password <password> \
  --scope <dc-ip>,<ca-host>,<share-host> --scope-domain <domain> \
  --output <run-dir>
```

Then use the same engagement settings to execute the discovered path:

```sh
purplesploit-validate autopwn --domain <domain> --dc-ip <dc-ip> \
  --user <user> --password <password> \
  --scope <dc-ip>,<ca-host>,<share-host> --scope-domain <domain> \
  --output <run-dir> --execute --yes --allow-destructive
```

The execution command asks for typed risk acceptance. Add `--dangerous` only
for an unattended run that has already accepted that warning. The execution
loop probes current conditions, chooses an eligible hop, verifies its receipt
and rollback, and scans again under a gained credential. It collects fresh
DC-only BloodHound path data for each authenticated identity by default;
temporary archives are removed. `--max-hops` and `--max-time` bound the run.
The report lists each attempted hop and whether the goal was reached.

Use `--share-protocol nfs` to search an in-scope NFS export; SMB is the default
share transport. A run may start without `--user` and `--password` if in-scope
share content yields a usable credential. Use `--as-cred <principal@domain>`
to start an execution from an existing private credential store entry.
`--no-bloodhound-rescan` disables automatic graph collection when the
collector is unavailable. `--bloodhound-zip <archive>` uses an operator-owned
graph snapshot instead.

The host and domain fence applies to each dispatched destination. No lab
hosts, accounts, templates, or credentials are built into the command.
