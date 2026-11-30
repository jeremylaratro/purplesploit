# ESC14 C/D computer subject mapping live review

The owned disposable lab first established feasibility in `run-95a75d`. A
computer account changed its own `dNSHostName` under a temporary self grant,
enrolled from a temporary no-SID template that accepted computer enrollment,
and received a client-auth certificate with the exact subject CN and no UPN or
SID. Separate target accounts carried existing issuer+subject (C) and
subject-only (D) mappings. The same PFX obtained each target TGT and a
cache-backed SMB login. The issuer mapping used AD's forward RDN order; the
first feasibility attempt with RFC 4514 display order failed, as expected.

The installed operator CLI ran both `ADCS-ESC14-C` and `ADCS-ESC14-D` in
`run-5e9500` with default cleanup. Each returned zero with `complete=true`,
every proof step positive, and exact computer DNS rollback verified. External
directory reads confirmed both target mappings unchanged and the computer's
DNS value restored after each invocation. The independent ad-lab-harness
scored both receipts **proved** (2 proved, 0 not proved, 0 inconclusive).

Run `run-a74edb` repeated both operator commands with `--retain-access`.
Each private store entry held both PFX and ccache after DNS restoration.
Exporting each retained PFX only into a disposable private folder obtained a
fresh target TGT again. The harness scored both receipts **proved** with
`--allow-retained`. The fixture then removed the store and export folders.

Both runs restored the saved template configuration to an identical parsed
JSON snapshot, removed the temporary template and computer ACL grants,
deleted each disposable target and the computer (individually recorded), removed the temporary KDC compatibility
setting, and left no loose PFX or ccache. The earlier feasibility runs also
completed fixture cleanup. Evidence is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc14cd-feasibility-20261130/`.

Injected-runner regressions use the real C/D and DCSYNC executors through
`autopwn.execute`: computer identity → mapped target ticket → rescan as target
→ DCSYNC goal. This proves typed handoff under controlled inputs, not a live
C/D-to-DA chain. Product runtime contains no lab host, account, template,
password, or KDC setting. The user `cn`/`name` route remains open, so the exact
ESC14 mind-map item remains partial.
