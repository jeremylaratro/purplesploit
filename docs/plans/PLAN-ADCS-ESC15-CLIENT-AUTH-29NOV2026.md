# ESC15 client-authentication policy path — 29 Nov 2026

## Operator outcome

Expose the direct ESC15 Client Authentication policy injection as its own
`purplesploit validate run ADCS-ESC15-CLIENT-AUTH` technique. The operator
selects a V1 template that allows an enrollee supplied subject, the issuing
CA, and the target principal. Keep the existing `ADCS-ESC15` enrollment-agent
path independent. Discovery may suggest the new path only from an ESC15
request surface; execution must still validate the issued certificate and its
mapped identity.

## Executable pieces

1. Register the new executor and read-only probe, and bind `--target` to the CA
   host. No template, CA, target principal, or endpoint comes from a fixed lab.
2. Request a certificate with Client Authentication application policy and
   the selected UPN. Validate that the issued certificate contains the injected
   policy before claiming proof.
3. Authenticate to LDAPS using Schannel. Require the observed certificate UPN
   and bound account to match the selected target. Mark this as a terminal
   identity proof; it does not produce a reusable credential for autopwn.
4. Register the key-material teardown before the request. Destroy the issued
   PFX on every exit, verify absence, and fail completion if proof or rollback
   fails. Test interrupted writes and false-positive output markers.
5. Run the standalone CLI in the owned lab with a private stored credential,
   retain only public evidence, and map the exact mind-map row only if the
   live predicate succeeds. Merge after the validation suite and PR CI pass.

## Decision tree

- If the template or CA is unknown, require an operator selector; do not infer
  a lab-specific name.
- If the request fails, no certificate is issued, or its application policy is
  absent, stop without claiming identity control and clean any created key.
- If Schannel binds to the selected account and cleanup is verified, report a
  completed proof. If it binds to another account, report failure.
- If cleanup is unverified after issuance, halt the chain as a dirty mutation.

## Unverified assumptions

- The installed Certipy version accepts the Client Authentication policy OID
  in a V1 template request and reports the issued PFX path consistently.
- A vulnerable lab CA may issue the certificate while LDAPS Schannel mapping
  can still fail because of domain policy. Only an observed matching bind is
  a successful terminal proof.
- ESC15 direct policy injection may not yield a PKINIT ticket; this path makes
  no credential-producer or automatic identity-pivot claim.

## Gate record

The standalone CLI issued and verified the policy-bearing certificate in the
owned lab, observed the selected Schannel identity, and verified PFX removal.
The public proof and its limits are in
`docs/reviews/ADCS-ESC15-CLIENT-AUTH-LIVE-29NOV2026.md`.
