# ESC14 explicit certificate mapping

## Operator outcome

`purplesploit validate run ADCS-ESC14` enrolls a client-authentication
certificate as the current account, adds a strong explicit mapping for that
certificate to an operator-selected target account, authenticates as the target,
and restores the target's original `altSecurityIdentities` values. It produces
a typed, authenticated target credential for a later scan. The CA, template,
target, and proof host are operator selectors; no lab values are defaults.

## Executable pieces

1. **Applicability and inputs.** Require current credentials, a CA host/name,
   a certificate template, a target account, and a proof host. The selected
   template must issue a certificate with client authentication and without a
   UPN `otherName` SAN, because a UPN SAN can block explicit Kerberos mapping.
   Start with ESC14 Scenario A from the original SpecterOps research; record
   Scenario B-D as separate variants instead of implying they are covered.
2. **Strong mapping.** Parse the newly issued PFX locally. Require a private
   key, certificate, and a Subject Key Identifier. Build `X509:<SKI>...` from
   the actual certificate. Read the target's current mapping values before any
   write, recheck immediately before the write, and preserve the entire prior
   set. A replace operation remains subject to a narrow concurrent-write race;
   unexpected readback values halt the restore rather than clobbering them.
3. **Proof and rollback.** Register rollback before writing. Add the mapping,
   independently read it back, request a TGT with `certipy-ad auth -username`
   explicitly set to the target, and verify a separate cache-backed SMB login
   line bound to that exact identity. Remove only the newly added mapping,
   independently read back the exact prior set, and destroy temporary issued
   PFX/cache files on success, failure, and interrupt. With explicit
   `--retain-access`, persist both bearer forms privately and leave the proved
   mapping in place. An unverified restore is dirty and stops composition.
4. **Modular handoff.** Capture a private ticket or recovered hash as a typed
   credential only after target-bound authentication succeeds and rollback is
   clean. Verify `ESC14 → rescan as target → another technique` with neutral
   fixtures and the real autopwn identity boundary.
5. **Owned-lab proof.** Stage a temporary computer account, its Machine
   certificate, and a narrow writable target fixture in the owned lab. Run the
   installed CLI path, score the public terminal proof where a truth facet
   exists, verify the target attribute is restored, and remove the fixture.
   Record Scenario A as partial coverage after the live proof. Merge after CI passes.

## Acceptance conditions

- No operator needs to call an internal executor or engine class.
- The certificate-derived mapping is strong and target authentication is
  independent of the starting account.
- Public receipts contain no PFX, ticket, hash, password, or local bearer path.
- A failed or interrupted write never yields a reusable target credential.
- The implementation and test data contain no fixed lab domain, host, IP,
  account, CA name, template, password, or hash.

Source: [SpecterOps ESC14 research](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).
