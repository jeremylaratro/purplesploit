# ESC5 retained AIA ACL proof — 29 November 2026

The owned lab was exercised through `purplesploit validate run ADCS-ESC5
--retain-access` with a disposable trustee and a temporary operator ACL on the
AIA object. The CLI read the baseline DACL, added a GenericAll ACE, and read
that ACE back. Its public receipt reported `complete=true`, `retained=true`,
`dirty=false`, and no errors; no rollback command ran inside the CLI.

An external DACL read before fixture cleanup found the trustee ACE still
present. The fixture then explicitly removed both temporary ACEs and the
trustee account, and a final DACL read found neither ACE. The earlier run
`esc5-aia-live-dc823d` is not counted as positive external proof because its
exact-text trustee checker failed to recognize the live ACL rendering; its
fixture cleanup succeeded. The repeat run `esc5-aia-live-b7b7e9` used a
principal-aware checker and passed every setup, proof, and cleanup check.

The harness scored the repeat receipt against an exact AIA fixture truth as
`inconclusive` under default rollback policy and `proved` with
`--allow-retained` (one proved, zero not proved, zero inconclusive). Evidence
is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc5-aia-live-b7b7e9/`.

An injected-runner test exercises the operator-facing automatic loop: retain
the ESC5 grant to the current identity, rescan that identity, then execute a
newly discovered DCSYNC hop. This is an orchestration regression test, not a
second live hop claim. The directory-object ESC5 path is still only part of
ESC5 overall, and no GOAD identifiers are in the shipped executor or probe.
