# ADCS inventory through the operator CLI

Use the focused, read-only command to see the CAs and certificate templates
visible to the current identity:

```sh
purplesploit-validate adcs-inventory --domain <domain> --dc-ip <dc-ip> \
  --user <operator> --password <password> --output <run-dir>
```

Replace angle-bracket placeholders with the engagement's values. The command
prints JSON and saves the same result to `<run-dir>/adcs-inventory.json` with
private file permissions. Add `--vulnerable` to show Certipy's vulnerable view.
The normalized result lists CA names and DNS hosts, template names and issuing
CAs, explicit ESC markers, and summary counts; it does not save Certipy's raw transcript or the
credential. An empty CA list with `status: complete` means the DC returned a
complete empty inventory. Tool errors, missing credentials, and incomplete
responses return `status: inconclusive` and exit 2.

To read with an identity already in the private credential store, supply
`--as-cred <principal@domain>` and the same `--output <run-dir>` instead of
re-entering its secret. The human-facing identity banner goes to stderr so
stdout remains machine-readable JSON.

`adcs-inventory` is an observation step. The normal `autopwn --execute` command
rescans under every newly gained identity before selecting ADCS or other
eligible hops; an earlier inventory is not treated as a permanent authorization
to request a certificate.
