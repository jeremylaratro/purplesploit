# ESC15 Client Authentication policy injection

Use this route when a V1 certificate template allows the enrollee to supply
the subject and the issuing CA accepts a requested Client Authentication
application policy. Select the actual CA, template, CA host, and target UPN
for the authorized environment. The tool requests the certificate, verifies
its policy, and requires an LDAPS Schannel bind as the selected target before
reporting success. It then destroys the issued PFX and verifies file absence.

```sh
purplesploit validate run ADCS-ESC15-CLIENT-AUTH \
  --domain example.test --dc-ip 198.51.100.10 \
  --as-cred operator@example.test --output ./validation-run \
  --target ca.example.test \
  --param ca=Example-CA --param template=V1Template \
  --param impersonate=pivot@example.test \
  --yes --allow-destructive
```

The selected credential can be one gained by an earlier technique. Use
`purplesploit validate creds list --output ./validation-run` to see public
selectors. For an initial operator-supplied identity, replace `--as-cred` with
`--user` and the appropriate authentication option.

This is a terminal identity-mapping proof. Schannel access alone does not
yield a reusable password, hash, or ticket, so the engine does not claim a
credential pivot from this route. The existing `ADCS-ESC15` technique covers
the separate Enrollment Agent application-policy path. A CA issuance record
may remain after local key cleanup; the receipt carries a revocation follow-up
advisory when a serial is available.
