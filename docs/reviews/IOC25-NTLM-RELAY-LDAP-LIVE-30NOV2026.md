# IOC25 NTLM-RELAY LDAP RBCD live proof — 30 Nov 2026

The `ldap_rbcd` variant was run through the ordinary `purplesploit-validate run NTLM-RELAY` CLI in the owned GOAD lab. The independent ad-lab-harness scorer returned `proved` (1/1; no inconclusive or not-proved result) against `truth/GOAD-proof.json`.

## Operator path and observed result

- Low-privilege `khal.drogo` credential drove the HTTP WebDAV coercion against BRAAVOS. A separately stored `daenerys.targaryen` credential was selected with `--cleanup-as-cred` for rollback only. No secret value was placed in the stored receipt or review.
- The operator supplied the LDAP relay target, coerced host, existing delegate account, callback DNS name, and reachable HTTP port as parameters. The callback DNS record and WebClient service were fixture setup outside product code.
- CLI receipt: `complete=true`, `terminal_fact.kind=rbcd_access`, `terminal_fact.ok=true`, `classification=action_succeeded`, `executor.verified_recipe=true`, `mutation.applied=true`, `rollback.performed=true`, `rollback.verified=true`, `dirty=false`.
- The fixture independently confirmed the RBCD attribute was absent at baseline and after the CLI returned; it also restored the original STOPPED WebClient state and removed the temporary DNS record. `cli_exit_code=0`, fixture `cleanup_verified=true`.
- Scoring command used `adlab.score_proof` with the exact CLI receipt and the reviewed GOAD proof truth facet. Result: `verdict=proved`, `counts.proved=1`, `recall=1.0`, `precision=1.0` for this single receipt. This does not certify the other IOC25 techniques.

## Recipe constraints

The relay target must accept the LDAP relay; the coerced host must send WebDAV NTLM to an operator-supplied DNS name and reachable HTTP listener. The delegate account must already exist. The coerced computer's raw RBCD attribute must be positively absent before the listener starts. A rollback-capable identity must remove the attribute and verify absence. Populated or unreadable baselines fail closed. Retention for this variant is unavailable because the proven recipe restores the write.

Product runtime values have no lab defaults. The lab-specific DNS and service setup remains in the research fixture outside purplesploit. The proof receipt and redacted fixture status are under `vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ntlm-relay-ldap-20261130/cli-live/`.
