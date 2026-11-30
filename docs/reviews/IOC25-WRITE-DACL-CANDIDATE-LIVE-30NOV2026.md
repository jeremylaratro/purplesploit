# WRITE-DACL: observed object ACE to manual proposal

The owned lab's normal low-privilege scan did not contain a direct WriteDacl
edge. A disposable fixture temporarily granted that right to the starting
account over an existing low-impact group. A fresh, domain-fenced BloodHound
scan observed the group ACE, and the executor's separate read-only DACL probe
confirmed the right. Purplesploit offered one bound `WRITE-DACL` proposal.

The operator ran that proposal in a separate Purplesploit CLI invocation.
The executor granted FullControl to the current account, positively read back
the written ACE, removed it, and verified rollback. The receipt reports
`complete=true`, a positive `file_write_readback` terminal fact, and
`mutation.rollback.verified=true`. The fixture then removed its temporary
WriteDacl ACE in a `finally` block; a final DACL read confirmed the account
had no remaining ACE on that group. This proves the individual operator
scan → proposal → execute route under a controlled right. It does not claim a
naturally present WriteDacl path or a downstream credential handoff.

The candidate projector accepts only a direct WriteDacl right on a user or
group object in the scoped domain. It does not infer WriteDacl from unrelated
rights or out-of-domain objects. The direct probe remains required at scan
time and at proposal acceptance. No lab identity, group, or address appears
in product runtime. The two public artifacts matched no private credential
value.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-write-dacl-20261130/`.
SHA-256: scan `fca249bbdb3f33259bc115e1996731c552afd9f5ef6467736c6ba0c47aab0ec6`,
separate run `936b85e355d8dcc1c3475f267a9899161f3ef254f4f33f615dbeccc519aa186c`.
