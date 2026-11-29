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

Successful mutating hops clean up by default. To keep proved access for later
manual or automated use, add `--retain-access` to the execution command. The
report records `access_lifecycle: retain` and marks retained hops with
`rollback: retained`; it never labels intentional retention as verified
cleanup. A failed hop or interruption still attempts cleanup. The current
retention adapters cover ADCS ESC2, ESC3, ESC6, ESC13, and ESC15 certificate
requests; other mutating techniques are skipped before their first write in
retain mode and emit `retention_unsupported`.

Retained PFX and Kerberos ticket material is saved in the private credential
store and can be inspected by metadata without exposing its value:

```sh
purplesploit-validate creds list --output <run-dir>
purplesploit-validate autopwn --execute --yes --allow-destructive \
  --domain <domain> --dc-ip <dc-ip> --scope <dc-ip>,<ca-host> \
  --output <run-dir> --as-cred <store-index>
```

Use the same output directory or specify the same `--cred-store-dir` on each
invocation. A retained certificate or ticket has its own expiry and can be
revoked by the CA; the store preserves bearer bytes, while the issuing command
also leaves its original files in the run directory with mode `0600`.
Selecting a stored Kerberos ticket also authenticates subsequent NetExec
discovery probes and SMB share searches, so the same ticket can be used for
`run SHARE-LOOT --as-cred <principal@domain> --target <share-host>`.
For an IP target, the operator host must resolve it to a DNS name so the SMB
Kerberos service ticket uses the host name; otherwise the reader fails closed.

Use `--share-protocol nfs` to search an in-scope NFS export; SMB is the default
share transport. A run may start without `--user` and `--password` if in-scope
share content yields a usable credential. Use `--as-cred <principal@domain>`
to start an execution from an existing private credential store entry.
`--no-bloodhound-rescan` disables automatic graph collection when the
collector is unavailable. `--bloodhound-zip <archive>` uses an operator-owned
graph snapshot instead.

The host and domain fence applies to each dispatched destination. No lab
hosts, accounts, templates, or credentials are built into the command.
