# LAPS ordinary CLI and credential reuse — positive owned-lab fixture

The stock ESSOS `BRAAVOS$` LAPS attribute was readable, but its password did
not authenticate as the local Administrator. A disposable fixture established
the complete recipe without changing the executor's success predicate:

1. An entitled lab administrator read and saved the existing LAPS attribute in
   a private temporary recovery file. SAMR created a unique local account and
   added it to local Administrators. Fresh SMB login returned `(Pwn3d!)`.
2. The lab administrator temporarily set that computer's `ms-Mcs-AdmPwd` to
   the disposable local account's password. The ordinary `purplesploit
   validate run LAPS` command used a separately supplied directory identity,
   the short AD computer name, and an operator override for the local account.
3. The receipt recorded `laps_read.ok=true`, `local_login.ok=true`,
   `complete=true`, and a positive `authn_success` terminal fact. The private
   credential store held the recovered password; a separate SMB login using
   that stored value returned `(Pwn3d!)` again. The independent
   `adlab.score_proof` verdict was `proved`.
4. The original AD LAPS attribute was restored with a positive LDAP readback.
   The fixture account was removed from Administrators, deleted, and absent
   on SAMR enumeration. A separate post-run SAMR read confirmed absence. The
   private credential store and temporary recovery file were removed.

The public receipt and report contain neither operator credential nor LAPS
password. This proves the generic executor and handoff on a controlled live
fixture. It does not claim the untouched lab's LAPS value currently works, or
certify every IOC25 pair.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/laps-positive-fixture-20261130/`.

- Fixture result SHA-256: `e92e6d6dc25d73fc985f08b26bf6490c89714a4ea0fa795e59c6266f8757c0a1`
- Ordinary CLI receipt SHA-256: `b047d8538e7c1ef1b63225ea695ea2d154b0c12e33bf4547d8829070b5c4a51e`
- Independent score SHA-256: `fdb4ac10b1a62525e89bf88d543003a7e0a48b63722c4bad4afe65419557a6f3`
