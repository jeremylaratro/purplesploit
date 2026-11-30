# CERTIFRIED low-privilege live proof and credential handoff

The owned GOAD ESSOS lab now has a positive CERTIFRIED proof from a low-privilege
starting account. The earlier 29NOV run issued a certificate but failed PKINIT;
the executor had assumed Certipy printed `Saved ...` paths. The installed
Certipy 5.1.0 prints `Saving certificate and private key to ...` and `Saving
credential cache to ...`. The executor therefore passed a nonexistent PFX path
to `auth` and could not thread its real ccache to DCSYNC. Both path parsers now
accept the observed wording.

A disposable CA oracle first issued a Machine certificate for a newly created
computer whose `dNSHostName` was the ESSOS DC. Its SAN contained that DC DNS
name; its extensions did not contain the Microsoft NTDS CA security extension
OID `1.3.6.1.4.1.311.25.2`. Certipy PKINIT returned 0, obtained a TGT, wrote
`meereen.ccache`, and printed a hash for `meereen$@essos.local`. The test
computer was deleted with a positive readback, and the PFX/cache were removed.
The [Microsoft protocol specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/e563cff8-1af6-4e6f-a655-7571ca482e71)
identifies that OID as the extension containing the AD object's SID. The
issued certificate plus actual PKINIT result establish this lab's vulnerable
fixture; extension absence alone would not establish exploit success.

The ordinary `purplesploit validate run CERTIFRIED` CLI then used the stored
low-privilege credential for **create, request, and PKINIT**. Its new
`--cleanup-as-cred` selector supplied a separate stored domain-admin identity
only to delete the test computer and verify absence. The receipt had
`complete=true`, `terminal_fact.ok=true`, and verified rollback; an independent
Certipy read confirmed the account was absent. The independent
`adlab.score_proof` verdict was `proved`. The first CLI proof lacked the
operator's CA-host alias and was judged `not-proved` despite successful
execution; a second invocation supplied `--host-alias
braavos.essos.local=srv03` and scored `proved`. No alias is embedded in
product runtime.

Finally, the operator ran the ordinary `validate chain` path with the same
low-privilege start and cleanup selector. Its path was `CERTIFRIED → DCSYNC`;
the engine carried the DC ticket cache into DCSYNC, replicated the krbtgt
record, reported `reached=true`, `escalation=true`, `clean=true`, and verified
the deferred computer teardown. The independent scorer marked **both**
receipts `proved`. This is a live two-technique handoff, not a claim that every
other ADCS or IOC25 pair is certified.

The lab's low-privilege creator cannot delete the new computer directly. A
run without the cleanup selector correctly reports an unverified rollback;
an out-of-band domain-admin cleanup was independently confirmed for that
diagnostic. The generic selector allows an operator who has a suitable
cleanup identity to keep the actual attack steps low privilege and the
proof-only lifecycle clean. Both operator passwords were absent from the
public receipts and chain report. Every test PFX/cache was removed, and the
temporary private credential store was wiped after the CLI proof.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/certifried-sid-oracle-20261130/`.
Selected SHA-256 values:

- CA oracle `result.json`: `b8c9d84e7dc0ef9f5fe119c02551397f8dcdc1673331028df5b8157de5b8e641`
- Scored CLI `cli-scored/receipts/CERTIFRIED.json`: `ef072ed98b6e675e0fc7de070586ce3d34f36b07a1198681ed7b4c8c2c45932b`
- Composed `chain-live/chain-report.json`: `3ce84b2880feb0cda7a4652a923affb3ebdd215cd43ff76d8697641e2013d329`
- Composed independent score `chain-live/score.json`: `af2def731410adc35b391aef2f8291ee3b0c25324cd2a67be01b2e97479ee84a`
