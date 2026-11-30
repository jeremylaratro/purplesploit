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
retention adapters cover ADCS ESC1, ESC2, ESC3, ESC5, ESC6, ESC10, ESC13,
ESC14, and ESC15, plus ADD-MEMBER group membership. Other mutating techniques are
skipped before their first write in retain mode and emit
`retention_unsupported`.

For an automated chain whose gained credentials and share loot should not
persist, add `--proof-only` to the execution command. The engine can use gained
credentials and SHARE-LOOT findings during that invocation, but keeps their
private stores in a temporary directory and removes it when execution ends,
including on interruption. An existing credential store stays intact, and a
selected `--as-cred` entry is copied into the temporary store for the run.
`--proof-only` conflicts with `--retain-access`. Receipts and the public audit
remain in `--output`; operator-supplied input files and tool-specific artifacts
outside those private stores are outside this cleanup contract. For a single
technique where no credential handoff is needed, `--no-collect-creds` also
prevents credential collection.

For ADD-MEMBER, a positive `memberOf` readback is required before membership
is retained. When the added member is the operator account and authentication
uses a password or NT hash, autopwn rescans that same account with fresh
authentication. A retained membership for another account stays available
for manual use, but does not cause the current account to rescan. A selected
Kerberos cache is not rescanned for new group rights because its ticket may
carry the earlier group state. Retained AD membership is a directory change;
it is not a new entry in `creds list`.

Retained PFX and Kerberos ticket material is saved in the private credential
store and can be inspected by metadata without exposing its value:

```sh
purplesploit-validate creds list --output <run-dir>
purplesploit-validate creds export <store-index> --output <run-dir> \
  --file <new-private-path.pfx>
purplesploit-validate autopwn --execute --yes --allow-destructive \
  --domain <domain> --dc-ip <dc-ip> --scope <dc-ip>,<ca-host> \
  --output <run-dir> --as-cred <store-index>
```

Use the same output directory or specify the same `--cred-store-dir` on each
invocation. A retained certificate or ticket has its own expiry and can be
revoked by the CA; the store preserves bearer bytes, while the issuing command
also leaves its original files in the run directory with mode `0600`.
`creds export` creates a new `0600` PFX or cache file and refuses an existing
path. ESC10 retains a Schannel-proved PFX after restoring the account UPN;
that PFX is available for manual certificate authentication. It is not
selected by `--as-cred`, which currently accepts password, hash, AES key,
and Kerberos cache credentials.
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
