# IOC25 UNCONSTRAINED-DELEG manual proposal proof — 30 November 2026

The owned-lab fixture created one disposable computer account with an
unconstrained-delegation flag, service SPNs, an RC4 key, and a DNS callback
pointing to the operator's listener. It confirmed those properties through
independent LDAP, DNS, and SMB reads. The account key entered Purplesploit's
private credential store. An ordinary read-only `discover --proposals
--as-cred 0` scan checked the victim DC's delegation flag, the current
account's key/SPN/DNS binding, and the callback address. It offered one
bound `UNCONSTRAINED-DELEG` proposal with an exact separate CLI command.

The separate `purplesploit validate run UNCONSTRAINED-DELEG --proposal ...
--as-cred 0 --yes` command captured the coerced DC machine ticket and used
it for a replication proof. Its receipt has `complete=true`,
`terminal_fact.kind=replication_dump`, and no errors. The independent
`adlab.score_proof` harness scored the unedited receipt **proved 1/1**.
Purplesploit ingested a recovered NT hash into its private store, then a
fresh `discover --as-cred` under that gained identity offered ten successor
techniques, including DCSYNC, PASS-THE-HASH, and SMB secret reads. This
establishes the manual scan → proposal → run → new-identity rescan path;
no successor technique was executed in this fixture.

The first scan revisions withheld a proposal because the probe did not read
the scan's bound selectors and the container lacked `dig`. The probe now
checks the current account by read-only LDAP and resolves the callback with
the configured DNS server through dnspython. The first proposal runs failed
honestly at coercion: Coercer requires an `LM:NT` argument, while a stored
NT hash is normally bare. The shared coercion command builder now adds the
empty LM field for bare hashes. The final scored CLI run had no diagnostic
instrumentation. Every failed and successful fixture run verified removal of
its temporary DNS record and computer account; the successful run also
removed its private credential store after the rescan and left no cache file.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-unconstrained-manual-20261130/`.
The final fixture is `ppuddad6fb/`; its scan, proposal, receipt, rescan, and
cleanup status are there. The independent score is `score.json`. The public
files checked contained no lab administrator password. No lab address,
identity, SPN, or credential is embedded in product runtime.
