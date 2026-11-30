# IOC25 three-hop local credential proof

On the owned lab member `srv03`, a low privilege AD reader used the ordinary
CLI to run LAPS, then selected its retained host-local password for SAM-DUMP,
then selected the stored RID-500 NT hash for PASS-THE-HASH. All three commands
completed. The final command made a fresh local SMB login and confirmed
administrator rights. Each selected credential stayed bound to the member;
the public receipt target retained the engagement AD domain.

The independent `adlab.score_proof` verdict was **proved** for all three
receipts (3 proved, 0 not proved, 0 inconclusive; recall and precision 1.0).
The disposable fixture restored the original LAPS attribute, removed the
reader's temporary directory group membership, removed the local admin group
membership, deleted the local account, and verified the account's absence.
It removed the private credential store and recovery file. Public output was
checked for the operator, fixture, and prior LAPS secrets.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/laps-sam-pth-20261130/`.

- Fixture result SHA-256: `d79b823d60d2a261b6cf2b966bc71009ccf524b409079ca99636b435219d4f4c`
- LAPS CLI output SHA-256: `6e32989d091bbedb9fd09368fc0cfc63f574936ae9377ddd13aa7deb15a3e549`
- SAM-DUMP CLI output SHA-256: `4881a9fe722889156766feb1d38a6b69e5161f459e2958486ff3fb9346ce0ef0`
- PASS-THE-HASH CLI output SHA-256: `cf1af558b019018a258df7a97a355413744a59d9c0dbf60843d56fa585349c2e`
- Independent score SHA-256: `dfdedeca20fd5ca5b3bd496b1fe3e9219afb9698cf3b95b9983c0151804fc839`

This proves one compatible three-hop operator route, not the IOC25 pair
matrix, automatic escalation to DA, or a causal four-hop path.
