# IOC25 local credential handoff: LAPS → SAM-DUMP

The first live pair gate passed on the owned lab member `srv03`. A low privilege
domain account read a temporary LAPS password for a disposable local
administrator. The ordinary `validate run LAPS` command proved the local
administrator login and stored the recovered password with `local` scope bound
to that member. A separate ordinary `validate run SAM-DUMP --as-cred 0`
selected that store entry, authenticated with local SMB semantics, read the
member SAM, and separately verified its RID-500 Administrator hash. The
engagement AD domain stayed in the public receipt.

The independent `adlab.score_proof` verdict was **proved** for both receipts
(2 proved, 0 not proved, 0 inconclusive; recall and precision 1.0). The
fixture restored the original LAPS attribute, removed the temporary directory
group membership, deleted the local account and administrator membership, and
confirmed account absence by SAMR. The private store and recovery file were
removed. No operator or fixture password appears in the public artifacts.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/laps-sam-pair-20261130/`.

- Fixture result SHA-256: `09f99aba791d53793995a69bbcac3c865e9c63b873d7fa7f54369eecbf24295b`
- LAPS CLI output SHA-256: `571bc465ea3a0057d726a59bdbb477b923b4cd23317359c243019240af63c772`
- SAM-DUMP CLI output SHA-256: `c370cb3634e4fd449651edbaecf8c5467bf4ba328d0ac990c0e20ea71191b687`
- Independent score SHA-256: `f9e257f16bea99fa2ae6d474bc3b096235cd51a92c9585cbc8e6e40222309e71`

This closes one compatible pair and its operator handoff. It does not certify
all IOC25 pairs, a three-hop path, or automatic local-credential scanning.
