# ADD-MEMBER: observed group ACL to manual proposal

The owned lab's ordinary low-privilege and administrator graph scans had no
direct writable group edge. To exercise the operator boundary, the fixture
temporarily granted a low-privilege account FullControl over an existing
low-impact group. A fresh `discover --bloodhound-rescan --proposals` read the
group ACE, then the direct executor probe independently confirmed the right
and that the account was not already a member. The scan offered one bound
`ADD-MEMBER` proposal for that group.

The operator ran the proposal in a separate Purplesploit CLI invocation. The
executor added its own identity to the group, confirmed membership through a
fresh LDAP read, removed the membership, and verified its absence. The receipt
reports `complete=true`, a positive `file_write_readback` terminal fact, and
`mutation.rollback.verified=true`. The fixture removed its temporary ACL
grant in a `finally` block; a DACL read confirmed that ACE was absent. A
separate LDAP read confirmed the account was no longer in the group. The
controlled fixture demonstrates scan → proposal → run for a group ACE; it
does not claim a naturally present group path in this lab or a downstream
credential handoff.

The candidate projector accepts same-domain group objects with directly
observed GenericAll or GenericWrite rights. Other group rights and inherited
group principal rights are not promoted by this change. The executor's own
probe remains required before the offer and again at acceptance. No lab
identity, address, or group is embedded in product runtime.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-group-acl-20261130/`.
SHA-256: fixture scan `7f57becf13254cd294b6734677992d8db6c341155571f0416758d058a8c45e78`,
separate run `13d5388e90b947954ef19e876b4fc4f246ada6a403f450bb3157e5a8dae67669`.
