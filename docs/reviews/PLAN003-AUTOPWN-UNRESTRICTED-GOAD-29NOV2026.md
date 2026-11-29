# PLAN-003 unrestricted discovery and routed GOAD proof — 29 Nov 2026

The production autopwn discovery callback, without a selected-technique
replacement, reached `S_DA` in the owned GOAD lab. It started without configured
credentials, read a temporary NFS `.env` holding a real low-privilege GOAD
credential, rescanned BloodHound under each gained identity, and executed
`SHARE-LOOT` → `ADCS-ESC1` → `DCSYNC`. ESC1 rollback was verified before the
driver followed the recovered DA identity. The independent ad-lab-harness proof
scorer marked the ESC1 and DCSYNC receipts `proved: 2`, `not_proved: 0`,
`inconclusive: 0` (selected-receipt recall and precision 1.0).

The first unrestricted run exposed a reporting defect: synthetic discovery
created every technique on every scoped host, so ESC1 and DCSYNC were logged
against the first host even when their explicit primary selectors sent tools to
the CA and DC. Autopwn discovery now routes candidates with an explicit
`target_host`, `dc_host`, `ca_host`, or `hosts` selector only to matching scoped
hosts. Unbound techniques retain their existing scope-wide discovery behavior.
The corrected live report records NFS `192.168.118.184`, CA `192.168.56.23`,
and DC `192.168.56.12` as the three targets, respectively.

The run used an explicit four-host fence, `--dangerous` acceptance, three-hop
limit, and a 900-second wall budget. The transient NFS fixture and private
credential/loot stores were removed. A scan of public evidence found no known
GOAD password. The NFS secret was staged for this test, and the run used
operator-supplied CA/template/impersonation selectors plus a BloodHound source;
it does not prove a fully selector-free route or every mind-map technique.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-routed-goad-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| `report.json` | `8a796cb9c2c3b3f9419ce70a8d48e42ef4d4c969238507dc67ce8dbefac55aae` |
| `score.json` | `11ad2c74189aa63c3d2af95b8e81556beb90b263bdf2b255c0b5d1d5886a23e2` |

Validation: 528 relevant tests passed; Ruff and `git diff --check` passed.
A broader 3,035-test run exposed 14 discover failures from this change's first
call-site form; those were fixed and all affected test files passed in the
528-test rerun. Four `test_error_recovery.py` fixture errors also reproduce on
unchanged `main` (`purplesploit.ui` is absent in that test environment).
