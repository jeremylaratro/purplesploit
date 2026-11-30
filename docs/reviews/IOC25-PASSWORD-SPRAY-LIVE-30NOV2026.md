# PASSWORD-SPRAY owned-lab proof

The ordinary `purplesploit validate run PASSWORD-SPRAY` CLI path ran in the
owned AD lab with one named account and one candidate password from private
0600 files. Both inputs came from an earlier lab fixture; this proves the
bounded executor, fresh login, and credential handoff, not password guessing
coverage. The product runtime contains no lab-specific values.

The first NetExec SMB login succeeded. The executor then used a new NetExec
profile and a separate private snapshot for a second login; that also
succeeded. The CLI receipt reports `complete=true` and a verified no-mutation
rollback state. The private credential store received one password credential.
An external third SMB login using that *stored* credential succeeded. A
secret-free check confirmed that the public receipt has no candidate value.
The operator then selected credential-store index `0` with `--as-cred` and ran
the read-only `discover` command. The CLI banner named the gained identity and
`PASSWORD-SPRAY` as its source; the scan returned 61 technique rows, 11 viable
and 35 unknown, with zero exploit executions. This is a live scan boundary
after the gained credential, not just a second direct NetExec call.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/password-spray-live-20261130-r2/`.
The receipt SHA-256 is
`ede7646471cb3dc370b33987f4fa5a47274c9bc8cf35ea6416918cd78cbaf910`.
`evidence.json` records the independent checks without the password, and
`rescan-summary.json` records the identity handoff and read-only scan. The
private credential store is retained for a later authenticated scan; staging
input files can be removed after review.

This proof covers one valid candidate and one account. It does not establish
the IOC25 compatibility matrix, a three or four hop path beginning with this
technique, or account lockout behavior across all directory policies. The
executor's account limit, ledger, lockout stop, private-file checks, and
negative cases are covered by unit tests.
