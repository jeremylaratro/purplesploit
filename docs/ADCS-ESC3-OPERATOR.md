# ESC3 through the operator CLI

The normal `autopwn --execute` command can select both ESC3 templates from a
current CA scan. It binds an observed Enrollment Agent template to a published
client-authentication template that requires one authorized signature, selects
a graph-confirmed target identity, and runs the two certificate requests. A
successful certificate and ticket-backed access add the gained identity to the
private credential store; the engine then rescans and continues toward DA.

To inspect the current CA/template facts first, run `purplesploit-validate
adcs-inventory` with the same domain, DC, and identity. The command saves a
machine-readable summary; autopwn still performs its own fresh reads.

For a credentialed start, supply the normal engagement values:

Replace each angle-bracket placeholder with the engagement's value.

```sh
purplesploit-validate autopwn --domain <domain> --dc-ip <dc-ip> \
  --user <operator> --password <password> \
  --scope <dc-ip>,<ca-ip> --scope-domain <domain> \
  --bloodhound-rescan --output <run-dir> \
  --execute --yes --allow-destructive
```

The terminal asks for typed risk acceptance. For an unattended run, add
`--dangerous` to accept that prompt explicitly. `--prefer-technique ADCS-ESC3`
tries an eligible ESC3 path before other eligible candidates; it never forces
an unobserved CA or template. If the CA's enrollment policy needs a different
proof host, set `--param ADCS-ESC3.target_host=<host>` within the scope fence.
No ESC3-specific selector is needed when the CA scan supplies a valid pair.

For a credential already in the same private run store, use
`--as-cred <principal@domain>` with the same `--output <run-dir>` instead of entering it
again. `purplesploit-validate creds list --output <run-dir>` shows available
identities without revealing their secrets. An NFS secret-search start can omit
the initial user and password, include the NFS host in the fence, and use
`--share-protocol nfs`; any usable credential found by SHARE-LOOT enters the
same rescan and candidate-selection loop.

The run's JSON report names the executed path and goal status. Each receipt
records the proof predicate and rollback result. A certificate request that
fails issuance, PKINIT, access proof, or verified local key cleanup cannot be
accepted as a successful identity hop.
