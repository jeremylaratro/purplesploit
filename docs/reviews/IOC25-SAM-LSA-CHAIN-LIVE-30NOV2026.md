# IOC25 SAM to LSA handoff — 30 Nov 2026

An owned GOAD Essos member was read with ordinary `run SAM-DUMP --as-cred`.
The command recovered four local SAM records and verified the RID-500 NT hash
through a separate local administrator SMB login. The recovered hash was
retained as a host-bound credential. A separate ordinary
`run LSA-DUMP --as-cred` command selected that credential for the same member,
read two LSA account credentials, and authenticated both separately. A further
NetExec login outside the executor confirmed a recovered credential. The
independent harness scored the two unedited CLI receipts **2/2 proved** with
zero not-proved or inconclusive receipts.

The generic chain engine has a synthetic non-GOAD contract test for the same
`SAM-DUMP → LSA-DUMP` handoff. It carries the verified SAM local-admin hash to
the LSA edge and reaches the LSA-specific capability-backed state only after
an independently authenticated LSA credential exists. Autopwn's identity
frontier keeps local credentials distinct by issuing host and avoids queuing
the same credential twice. This is a conditional member-host handoff, not a
claim that every SAM read yields useful LSA secrets or that the starting
identity gained domain privileges.

Research-only setup and artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/sam-lsa-20261130/`.
Run `run-a91562d8` removed its private credential store after proof. No
password or NT hash is in this review or the public receipts. SHA-256 digests:

- SAM-DUMP receipt: `67e7e76fd8538dd0ca8b97016404e8b795df4e0511d9f6a3f385ff27789e3b7e`
- LSA-DUMP receipt: `d84f00a254b40fa49e95d8dbe3c69c8a8a4be7bb51e3e86afb3bf8ce2b108b81`
- Independent score: `9a90542941a2e8cfc29614b0a030f63f96901c05f7f24dfb61fb1b032a5d23c0`

Lab addresses, accounts, and starting credential setup remain in the
research fixture. Product runtime receives them from operator input or verified
typed producer output.
