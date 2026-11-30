# IOC25 pass-the-hash to SAM handoff — 30 Nov 2026

An owned GOAD Essos member accepted a recovered RID-500 NT hash through the
ordinary `run PASS-THE-HASH --as-cred` CLI and reported a fresh local-admin
SMB login. The executor retained a host-bound credential in the private store.
A separate ordinary `run SAM-DUMP --as-cred` command selected that entry,
read four local SAM records on the same member, and authenticated the RID-500
hash again. An additional NetExec login outside the executor confirmed local
Administrator rights. The independent harness scored both unedited receipts
**2/2 proved**; there were no not-proved or inconclusive receipts.

The generic chain engine has a synthetic non-GOAD contract test for
`PASS-THE-HASH → SAM-DUMP`. Its second edge consumes the exact host-admin
product and establishes `S_looted_creds` only after the recovered hash is
independently authenticated. A different SAM target is rejected before any
external tool call. This establishes one compatible pair under the observed
conditions, not universal SAM access from every host-admin credential.

Research-only setup and public artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/pth-sam-20261130/`.
Run `run-77a36baa` removed its private credential store after proof. No
password or NT hash is in this review or the public receipts. SHA-256 digests:

- PASS-THE-HASH receipt: `0eb0988c536ef982cdedce7333c5954a9773bf5248465cb2180bc942cacde46f`
- SAM-DUMP receipt: `67e7e76fd8538dd0ca8b97016404e8b795df4e0511d9f6a3f385ff27789e3b7e`
- Independent score: `0d5efa6f41511c76804c843fd6d20b5a938d8c2bea020edfea20bfc34482d102`

Lab addresses, accounts, and seed setup remain in the research fixture.
Product runtime receives targets and identity material from the operator or
verified typed producer output.
