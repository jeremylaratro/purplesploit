# PLAN-004 four-hop live and operator CLI proof — 29 Nov 2026

The owned lab reached `S_DA` through four executed techniques:

`SHARE-LOOT` → `GENERIC-ALL` → `ADCS-ESC1` → `DCSYNC`.

The run began without configured credentials. A transient NFS `.env` supplied
one known low privilege account. SHARE-LOOT recovered it. A fresh BloodHound
candidate under that account led to GenericAll, which recovered a second
identity. A fresh scan under that identity selected ESC1 and recovered the
final identity; DCSync then proved the goal. The public path records four
distinct scan identities. GenericAll and ESC1 each reported verified rollback.
The independent `adlab.score_proof` scorer marked the three scored receipts
`proved: 3`, `not_proved: 0`, `inconclusive: 0`, with selected-receipt recall
and precision `1.0`. The staged NFS host has no GOAD truth facet and is judged
by its read-only receipt and the subsequent real identity re-scope.

The **shipped CLI**, using production discovery and no Python discovery callback,
also reached the same four-hop path. Its operator-selectable
`--prefer-technique GENERIC-ALL` option tried that viable pivot ahead of the
shorter ESC1 route. All normal probe, fence, risk-acceptance, hop/time, and
rollback gates remained active. A default-priority CLI run independently
reached the goal through the shorter `SHARE-LOOT → ADCS-ESC1 → DCSYNC` path.
The local Kali container initially held an older CLI copy; the live CLI runs
used the validation package from this tested worktree.

The transient NFS fixture and private credential/loot stores were removed.
Nine public report, audit, receipt, and score files were checked against 24
known lab secrets; none appeared. The run does not claim the staged secret
was naturally exposed, or that every production technique is interchangeable.

Evidence roots:

- `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-four-hop-goad-20261129/` (receipt capture and independent score)
- `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-cli-four-hop-goad-20261129/` (operator CLI four-hop report and audit)

| Public artifact | SHA-256 |
| --- | --- |
| Four-hop engine `report.json` | `4d01638416d321aaa185aa77903cbdd0702cddd7de1b6c0865953688ff0d4885` |
| Independent `score.json` | `eb34365d9a7123ff58a59760a97c1ad70793c4a3f509af8fd118287725e235ef` |
| CLI `cli-report.json` | `b61dd2098609bc36a693677b8fc37de451bf87412967f75abf97e7015d7324ee` |
