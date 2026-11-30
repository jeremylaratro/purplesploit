# ESC14 C/D user subject route

## Boundary

The existing C/D modules exercise a computer's `dNSHostName`. The remaining
subject route uses a user whose certificate subject CN comes from its own
directory `cn`/`name`. Active Directory changes those together through an LDAP
ModifyDN rename. The user account's `sAMAccountName`, UPN, GUID, and parent must
remain bound through the temporary rename and exact restoration. Only an
existing target mapping may be consumed; the target mapping, CA, template, and
KDC are never changed by the operator module.

## Executable pieces and gates

1. **Baseline and selector.** Read the target's existing issuer+subject or
   subject-only mapping. Require one selected `CN=<safe value>` mapping. Read
   the current user by `sAMAccountName` and require a simple CN RDN, matching
   `cn` and `name`, a stable GUID, and an unchanged parent. The selected
   password or NT hash is carried through the existing `bloodyAD` auth path.
2. **Rename and rollback.** Use `bloodyAD set object` on the exact baseline DN
   with the new `distinguishedName`; its LDAP path performs ModifyDN. Read back the
   new CN, name, DN, GUID, and parent. Register teardown before the write. On
   every exit or interrupt, restore the exact prior RDN only if the observed
   object still has the mapped CN and original GUID/parent. A foreign rename or
   unreadable state remains dirty and halts chaining.
3. **Certificate and identity.** Request a certificate using the renamed user's
   existing enrollment right. Require private key, client-auth EKU, exact mapped
   subject and issuer when applicable, and absence of UPN/SID identifiers.
   Require a target TGT and a second cache-backed target login. A tool exit or
   matching certificate alone is not success.
4. **Operator lifecycle.** Add separate C-user and D-user executor IDs to the
   CLI, probe registry, and typed handoff registry. Default proof mode restores
   the RDN and destroys loose bearer files. Explicit retention stores the
   proved PFX and ticket privately after restoration. No successor sees a
   capability after an incomplete proof or dirty rollback.
5. **Evidence.** Test wrong identity, wrong mapping, ambiguous mapping, changed
   baseline, foreign rename, wrong certificate, failed PKINIT, failed target
   login, interruption, and retention. Run the ordinary CLI in disposable owned
   lab fixtures for C and D; independently read back user identity and target
   mapping after cleanup, and check private file deletion. Only then consider
   changing the exact `adcs/6/14` ledger from partial.

The route is applicable only when the user can rename itself and a compatible
template/KDC accepts the weak mapping. It creates no fictitious edge for other
credentials or environments.
