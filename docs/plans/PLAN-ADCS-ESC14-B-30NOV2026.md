# ESC14 Scenario B: pre-existing email mapping

Scenario A changes the target's `altSecurityIdentities`. Scenario B instead
uses an existing weak `X509:<RFC822>` mapping on a user target, changes the
current account's `mail` attribute to that mapped email, enrolls a certificate,
and authenticates as the target. It is applicable only where the directory,
template, and KDC allow this weak mapping. [SpecterOps describes the scenario](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/);
[Microsoft classifies RFC822 mapping as weak and documents full enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

## Executable pieces

1. Feasibility: use a disposable target and victim in the owned lab, a
   temporarily modified no-SID template with email SAN, and a temporary KDC
   compatibility setting. Preserve and independently verify every baseline.
2. Add `ADCS-ESC14-B` as a separate operator-dispatchable module. Require one
   selected existing RFC822 mapping, an exact victim read, and a separate
   authorization gate before changing `mail`. Register teardown before the
   write. Never modify the target mapping, CA template, or KDC setting.
3. Require a newly issued client-auth certificate with the selected email SAN,
   no UPN SAN, and no SID extension. Prove target PKINIT and a second exact
   target cache-backed login. Restore the victim's exact prior `mail` value and
   destroy temporary bearer files on every exit and interruption. `--retain-access`
   stores the proved PFX and ticket privately after restoring `mail`.
4. Emit the target's typed ticket credential only after proof and verified
   rollback. Cover wrong mapping, wrong certificate, wrong principal, login
   failure, concurrent write, interruption, and retention in tests.
5. Run the installed CLI in the owned disposable fixture; verify the target
   mapping and victim mail restoration, template and KDC baseline, account
   removal, and absence of loose bearer files. Only then mark this module
   verified and advance the ESC14 coverage claim. Merge after full CI.

The template flag meanings follow [Microsoft's name-flag reference](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1)
and [enrollment-flag reference](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/ec71fd43-61c2-407b-83c9-b52272dec8a1).
