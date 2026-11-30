# GPO-ABUSE read-only preflight

The owned lab has three GPOs. The two default policies are linked to the
domain and Domain Controllers OU. The remaining `ansible-laps` GPO is linked
to an OU containing one member computer. All three have matching LDAP
`versionNumber` and SYSVOL `gpt.ini` `Version` values. None has an existing
`ScheduledTasks.xml` baseline.

The prior executor would leave a new empty scheduled-task file after its
rollback when the baseline is absent. This change blocks such a run before
mutation. The recipe still updates only the LDAP version
and omits the GPO's scheduled-task client-side extension assignment. A live
write would therefore produce an ambiguous client-execution result and a
residual file. The recipe remains unverified. The next implementation must
create and delete the missing preference path cleanly, update both versions
and the extension list, and prove a client-side marker on the one-host link.

Read-only inventory evidence:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/gpo-preflight-20261130/result.json`.
