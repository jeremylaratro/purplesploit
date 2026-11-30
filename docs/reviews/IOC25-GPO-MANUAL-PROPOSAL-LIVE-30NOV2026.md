# GPO-ABUSE separate scan and execution proof

An owned-lab fixture granted one temporary direct policy ACE to the operator,
then removed it in a `finally` block. A normal `validate discover --proposals
--bloodhound-rescan` command collected GPO ACLs through LDAP and found one
GPO-ABUSE candidate. The scan bound the policy GUID from the GPO distinguished
name and the operator's scoped linked host into a private proposal. A separate
`validate run GPO-ABUSE --proposal` command rechecked the ACE, executed the
linked-client task proof, and verified rollback. The fixture's client refresh
completed; the public receipt has `complete=true`, terminal `ok=true`,
rollback `verified=true`, and `dirty=false`.

An independent read-only scorer checked the post-run LDAP and SYSVOL versions,
extension list, absence of the task XML and created directories, absence of the
client marker and scheduled task, absence of the fixture ACE, receipt status,
and private store cleanup. All 15 checks passed. Receipt SHA-256:
`65a7bb73696ff225056c256f3c75764e433fbd206f74257f744c144487faf127`.
The research scripts, status, receipt, graph diagnostic, and score are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-gpo-manual-20261130/`.

The first graph scan found no candidate because the collector omitted the
`Container` method, which supplies GPO objects. After adding it, a second
scan still found no matching policy because BloodHound's `ObjectIdentifier`
is the AD object's GUID; the executable GPO GUID is in its distinguished name.
The corrected mapper yielded one candidate in a fresh graph diagnostic and
one proposal in the final operator scan. An earlier explicit-selector run
proved the separate-command path but missed client execution because the
fixture's refresh timer started before the long scan; moving it to the run
boundary resolved that fixture issue. All fixture ACEs were removed, and no
GPO GUID, account, address, or password from this lab entered product runtime.

GPO-ABUSE remains a terminal proof node: cleanup leaves no typed access or
credential product. This proof closes its manual operator path, not the
complete IOC25 per-technique and ordered-handoff gate.
