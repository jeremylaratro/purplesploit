# IOC25 pass-the-hash to LSA handoff — 30 Nov 2026

An owned GOAD Essos member accepted a recovered RID-500 NT hash through the
ordinary `run PASS-THE-HASH --as-cred` CLI. Its receipt reports a fresh SMB
login with `local_admin=true`. The executor stored the proved hash as a
host-bound credential. A separate ordinary `run LSA-DUMP --as-cred` command
selected that entry and read two LSA account credentials from the same member.
Both extracted credentials authenticated in the executor's separate SMB
checks; a further direct NetExec login outside the executor confirmed at least
one recovered credential. The independent harness scored the two unedited
CLI receipts **2/2 proved** against the reviewed target facets.

The generic chain engine also has a synthetic, non-GOAD contract test for
`PASS-THE-HASH → LSA-DUMP`: the second edge consumes the exact host-bound
local-admin product and establishes `S_looted_creds` only after a fresh
credential login. A wrong-host LSA target is rejected before any tool call.
This establishes one compatible pair under the observed member conditions;
it does not claim that every local administrator can recover useful LSA
credentials or that any other IOC25 pair is compatible.

Research-only setup and redacted artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/pth-lsa-20261130/`.
Run `run-6e166fd3` used a private credential store and removed it after the
second command. No password or NT hash is in this review or the public
receipts. The exact receipt SHA-256 digests are:

- PASS-THE-HASH: `0eb0988c536ef982cdedce7333c5954a9773bf5248465cb2180bc942cacde46f`
- LSA-DUMP: `d84f00a254b40fa49e95d8dbe3c69c8a8a4be7bb51e3e86afb3bf8ce2b108b81`
- Independent score: `bb4aba36339e3ee1607e3a1d5d66484b5b95bcef6d962fea64712a9fd660c5c1`

Lab addresses, accounts, and seed-credential setup live only in the research
fixture. Product runtime takes all targets and identity material from the
operator or from verified, typed producer output.
