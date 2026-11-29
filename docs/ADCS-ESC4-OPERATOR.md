# ESC4 through the operator CLI

`autopwn --execute` can now select an ESC4 template from the current identity's
Certipy vulnerable view, bind its published CA and an observed DA target, and
run the existing snapshot → temporary template update → certificate request →
PKINIT → ticket-backed access → restore recipe. It rescans under the gained
identity before selecting the next hop. An unverified template restoration
halts the execution loop.

For a credentialed start:

```sh
purplesploit-validate autopwn --domain <domain> --dc-ip <dc-ip> \
  --user <operator> --password <password> \
  --scope <dc-ip>,<ca-ip> --scope-domain <domain> \
  --prefer-technique ADCS-ESC4 \
  --output <run-dir> --execute --yes --allow-destructive
```

Replace placeholders with engagement values. The terminal asks for typed risk
acceptance; `--dangerous` explicitly accepts that prompt for an unattended
run. `--prefer-technique` changes the order of eligible candidates and cannot
force a template whose ESC4 permission marker was not observed. The CA,
template, and impersonated account require no ESC4-specific selectors when
the current CA and BloodHound reads supply them.

The CLI collects fresh DC-only BloodHound path data for each authenticated
identity by default in `--execute` mode. It removes temporary collector
archives. Use `--no-bloodhound-rescan` when the collector is unavailable; this
also disables the automatic ESC4 candidate projection unless a graph archive
is supplied with `--bloodhound-zip`. The run report names the executed path
and goal status. The ESC4 receipt records the certificate and access
predicates and the verified restore. The
run directory also holds the saved original and post-restore template JSON;
their equality is an independent configuration read-back. CA issuance records
may still require a revocation decision after local key cleanup.
