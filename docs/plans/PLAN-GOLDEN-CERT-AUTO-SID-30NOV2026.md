# Golden Certificate SID discovery

The ADCS mind-map forge command supplies a CA PFX and principal UPN, but no
principal SID. The current `GOLDEN-CERT` executor requires a SID override.

1. Make `user_sid` optional. Before forging, query the configured DC for exactly
   one `sAMAccountName` and full `objectSid` using the operator's current
   credential. Escape the LDAP filter and reject mismatches, duplicates, tool
   failures, and malformed SIDs. Preserve the explicit override.
2. Bind the resolved SID to Certipy forge. Keep the PKINIT and ticket-backed
   admin proof and private-file cleanup unchanged. Emit only a redacted lookup
   step in the public receipt.
3. Test exact matching, failed/ambiguous reads, override behavior, and cleanup.
   Prove the operator CLI chain in the owned lab without a supplied SID. Claim
   `adcs/4/4` implemented only after that proof.
4. Pass the full validation suite and release checks; merge to main and verify
   post-merge CI.

The query format follows [NetExec's LDAP query documentation](https://www.netexec.wiki/ldap-protocol/query-ldap).
The SID flag follows [Certipy's forge reference](https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference).
