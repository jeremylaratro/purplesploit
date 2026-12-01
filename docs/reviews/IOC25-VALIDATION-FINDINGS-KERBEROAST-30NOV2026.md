# IOC25 validation findings — KERBEROAST + toolchain (30NOV2026)

First technique validated end-to-end against GOAD (essos, vagrant). The technique CODE works; the
blockers are non-Kali toolchain provisioning (purplesploit's deploy target is Kali, where these
exist natively).

## KERBEROAST
- **roast: WORKS.** Once `impacket-GetUserSPNs` resolves, purplesploit roasts `sql_svc` and captures
  the `$krb5tgs$23$` hash (verified against the raw tool). `--param principal=<spn>` binds the target
  (discover/proposals enumerates roastable SPNs via `ldap_candidates.py` `(servicePrincipalName=*)`).
- **crack: host-limited.** Needs hashcat (working OpenCL) or john + a wordlist. This headless host's
  hashcat (Kali-rootfs binary on /mnt/goad-ssd) fails with "OpenCL/: No such file or directory"; john
  is absent. On Kali both exist. Crack success is also wordlist-dependent.

## Toolchain findings (fixed / to fix)
1. **impacket Kali-name mismatch (FIXED in installer).** Code invokes 14 `impacket-<Name>` commands
   (a Kali `impacket-scripts` convention). The pip `impacket` wheel ships **0 console scripts**
   (installs `<Name>.py`). On non-Kali hosts none of the `impacket-*` names exist →
   KERBEROAST/ASREP/dumps/RBCD/relay/forging can't run. `install-ad-toolchain.sh` now shims all 14
   `impacket-<Name>` → the installed `<Name>.py`. Documented in `docs/DEPENDENCIES.md`.
2. **certipy name (already fixed):** `certipy-ad` shim.
3. **Honest-error gap (OP-1c, to fix):** when a cracker is absent the crack step reports
   `crack_failed`, and the roast fallback (nxc) masked the absent `impacket-GetUserSPNs` as
   `roast_no_hash` instead of `missing_dependency:<tool>`. Wire `missing_dependency_from_result`
   into the roast/crack and the remaining direct-RunResult executors.

## Validation method confirmed
Per technique: supply the GOAD vantage + inputs → run `validate run <TECH>` → confirm the typed
product. Direct-proof techniques (dumps, ADCS issuance, ACL writes, LAPS, SHARE-LOOT) are fully
validatable on this host; crack-dependent ones (KERBEROAST/ASREP) validate the roast here and the
full proof on Kali.
