# Reviewed operator path: four-hop live proof

The shipped CLI with `autopwn --execute --review-hops` presented and received
separate `yes` approvals for four successive paths in the owned AD lab:

`SHARE-LOOT` (NFS) → `GENERIC-ALL` → `ADCS-ESC1` → `DCSYNC`.

The engine rescanned as each gained identity. `GENERIC-ALL` and `ADCS-ESC1`
both reported verified rollback before the next identity scan. The final
`DCSYNC` receipt completed and the public report states `goal_reached: true`.
The operator command used an explicit four-host scope fence, a four-hop
budget, a 900-second wall budget, a pinned BloodHound archive with live
per-identity refresh, and public host aliases for the independent scorer.

The [ad-lab-harness proof scorer](/srv/share/dev/ad-lab-harness/adlab/score_proof.py)
graded the three truth-covered receipts `proved: 3`, `not_proved: 0`,
`inconclusive: 0`, with recall and precision `1.0`. `SHARE-LOOT` used a
temporary NFS `.env` fixture seeded with a known low privilege credential;
this proves that discovery and handoff route, not that the untouched lab
naturally exposed that credential. The NFS read-only receipt and subsequent
fresh identity scan corroborate its use. The CA retains its ordinary issuance
record; ESC1's verified cleanup covers bearer key material.

The first run reached the same goal but its ESC1 and DCSync receipts used IP
targets while the scorer truth facet used host IDs, producing two
`target_not_vulnerable` mismatches. A second unmodified execution supplied
the CLI's `--host-alias` options. Its original receipts scored 3/3; no
receipt was edited after execution.

Both runs removed the staged NFS file. The corrected run removed credential
and loot stores in the container; an external check confirmed their absence.
A comparison against configured lab user passwords found no matches in the
public report, transcript, audit, or receipts. The product runtime contains
no lab-specific target or credential.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-reviewed-scored-live-20261130/`.

| Public artifact | SHA-256 |
| --- | --- |
| `report.json` | `4b372950307456626dfec5b14390355429585c521b9ffbb5675ec0392e40d50f` |
| `score.json` | `aa51c8e338fbad9914b4823f04d87b2504543b546521309995221eca27668068` |
| `cli-transcript.txt` | `d398f43a0dcd8b38c8181c89a62ac002655397953cc050fb291ecc7bcb12bab1` |

This establishes the reviewed four-hop operator flow for these four
techniques. It does not certify the complete 25-technique IOC matrix or
every compatible pair.
