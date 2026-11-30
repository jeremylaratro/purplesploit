# IOC25 cross-host credential handoff: LSA to gMSA

A member's LSA secrets can include its machine account NT hash. If that
machine account is entitled to read a gMSA managed password, the hash should
be usable for a later LDAP query on the DC. The existing GMSA-READ executor
reads a hash but does not independently authenticate it or establish a
capability-backed chain state.

## Executable steps and gates

1. Confirm the owned lab's LSA machine hash authenticates to LDAP, can read a
   gMSA hash, and that the recovered gMSA hash independently authenticates.
   The read-only diagnostic passed all three checks.
2. Add a typed `S_nt_hash_creds` input to GMSA-READ and a distinct
   capability-backed `S_gmsa_creds` product. Require a separate LDAP login
   before either that product or the generic looted-credential product is
   emitted. Keep NetExec's database in a temporary workspace.
3. Test a causal `LSA-DUMP → GMSA-READ` path against a synthetic domain,
   including failed authentication and secret-free receipts. Preserve the
   operator's configured DNS domain when a recovered domain credential names
   its equivalent NetBIOS short realm.
4. Run two separate ordinary CLI commands in the owned lab, selecting the
   LSA-recovered machine hash for GMSA-READ. Authenticate the final gMSA hash
   outside the executor, independently score both unedited receipts, and
   remove the private store.
5. Add the reviewed pair only after the score is proved. Run the wider suite,
   release-bundle tests, and GitHub CI before merging.

This path depends on the machine account's actual gMSA read permission. The
proof is a credential handoff, not a generic escalation from every LSA dump.
