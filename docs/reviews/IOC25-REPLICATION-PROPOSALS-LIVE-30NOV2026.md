# Replication proposals from an observed administrator identity

A stored administrator NT hash in the owned GOAD lab previously produced
`unknown` DCSYNC and NTDS-DUMP scan rows. The LDAP response showed Domain
Admins membership on an unlabeled NetExec `memberOf` continuation line. The
probe recognized only the first labeled group. It now requires a matching
returned account and a clean Domain Admins group line; status banners cannot
establish that fact. Existing membership and primary-group checks remain.

The operator ran `purplesploit validate discover --proposals` with the stored
credential and DC IP in scope. The read-only scan offered separate DCSYNC and
NTDS-DUMP proposals with no technique selectors. In separate CLI invocations,
the operator accepted each proposal. Both receipts report `complete=true`
and a positive terminal fact. The independent `adlab.score_proof` harness
scored the unedited DCSYNC and NTDS-DUMP receipts **proved**, one at a time,
against the reviewed DC host alias. The NTDS run used `--no-collect-creds`
to keep its full-domain output out of the persistent credential store. These
are terminal read techniques; neither performs a directory mutation.

The public scans, runs, receipts, and score files contained none of the
private credential-store values. This establishes the individual manual
scan-to-run path for these two techniques on this observed administrator
identity. Other replication grants, missing rights, and the complete IOC25
matrix remain separate gates.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-replication-probe-20261130/`.
SHA-256: scored scan `3ce8c37345d7a3831c6b66fccaf57a369dbaea98719476bf0fb48ea65709842f`,
DCSYNC receipt `9183fba6ba483d845c55e4a389bf36e676fe497c5118ff5dd541d134b20dcc73`,
DCSYNC score `4a3020c3ff34f12bc02be0ce0c84c363309e94cec048581b358eb0a8f5f4966f`,
NTDS-DUMP receipt `45efc90eb89275df782157d9424c9eaa747768b28a4218bec7ad7ef93449af3c`,
NTDS-DUMP score `1690524c1cc2a50fba5a4a74554b8dd5290a878b9ee2235beeeb7d6bb0adaa7d`.
