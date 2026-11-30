# Operator-led v1 gate: current-state audit

Date: 30 November 2026. Baseline: `main` at `7c17744` (PR #308). Scope: the operator-led **scan → review → run one pathway → retain and reuse result → scan again** workflow requested for v1. Automated hopping belongs to v2. This is a source and focused-test audit, not a new live proof.

## Verdict

**Gate open.** The proposal, execution, and private credential-store primitives exist. An operator cannot yet provide the requested inputs to one scan command and get a complete AD-pathway scan plus a tracked, background search of multiple mounted SMB/NFS roots. The pieces also lack a single end-to-end acceptance proof for this workflow. Technique registration or a verified recipe must not be reported as v1 operator-workflow certification.

| Required behavior | Current evidence | Gap / status |
| --- | --- | --- |
| One CLI scan with username, password, domain, DC | `validation/cli.py:185-194` accepts those fields; `creds add` at `:408-457` prompts and stores a starting identity. | `discover --proposals` rejects raw credentials without `--as-cred` (`:496-500`). Operator must run a separate add command before a proposal scan. **Open.** |
| Discover AD paths from direct queries and BloodHound | `validation/orchestrator.py:323-482` combines direct LDAP/ADCS candidates, optional BloodHound ACL/GPO/ESC4 projections, and technique probes. `validation/cli.py:275-287` exposes the graph options. | One `--bloodhound-zip` input; graph errors collapse to `unavailable` (`orchestrator.py:393-414`). The operator cannot see why a source was skipped or which source produced each candidate. **Partial.** |
| Optional Nmap output influences scan | Shared `--nmap` feeds `ValidationConfig.nmap_input` (`validation/cli.py:104,200`). `CliAranumRunner` consumes it for `pipeline` (`validation/orchestrator.py:52-75`). | `discover` does not consume `nmap_input` (`validation/cli.py:714-726`, `orchestrator.py:323-482`). Passing `--nmap` to discovery gives a false impression that host evidence was used. **Open.** |
| Multiple already mounted SMB and NFS locations | SHARE-LOOT has SMB/NFS transport and its own crawl/mount mode (`validation/cli.py:241-258`, `validation/executors/share_loot.py`). | CLI accepts neither operator-supplied mounted roots nor multiple roots in one scan. Its `mount` mode mounts a discovered network share; it does not mean “scan this mounted path.” **Open.** |
| Long share search in a subprocess with log/progress | SHARE-LOOT has bounded, contained crawling and loot rules (`validation/executors/share_loot.py`, `validation/executors/loot_rules.py`). | No share-job CLI, durable job state, background worker, status command, or progress log. **Open.** |
| Present pathways; operator selects and executes one | `discover --proposals` emits saved, reviewable commands; `run --proposal` repeats prerequisite checks before execution (`validation/proposals.py`, `validation/cli.py:714-744`). | Core behavior exists when the identity is pre-stored and candidates satisfy proposal eligibility. Coverage and failure reasons need an operator-facing scan summary. **Partial.** |
| Ingest successful access for another manual scan | `on_capabilities` writes standardized credentials to a private store (`validation/cli.py:697-707`, `validation/credential_store.py:60-101`); `--as-cred` resolves a stored identity (`validation/identity.py`). | Ingestion exists, but the v1 workflow has no unified scan/run/rescan proof. Capability collection is called after execution even if a receipt is incomplete (`validation/executors/base.py:803-808`); the UI must distinguish recovered material from independently usable access. **Partial.** |
| Operator obtains result for manual use outside Purplesploit | `creds list` gives metadata; `creds list --show-flag` reveals on `/dev/tty` (`validation/cli.py:466-475`). `creds export` writes retained PFX/ccache files (`validation/credential_store.py:106-129`). | There is no explicit private file export for password/hash material; terminal reveal is available. Define a safe, documented manual handoff for every supported credential type. **Partial.** |
| Environment independent implementation | No GOAD names, domains, or `192.168.56.*` strings were found by a targeted search of Python validation/capability runtime paths. | This is a bounded source search, not proof of portability. Acceptance must run with generic fixtures and a separately configured lab; no lab-specific values in runtime defaults. **Pending proof.** |

## Evidence and limits

- Focused regression run: `PYTHONPATH=python python3 -m pytest -q python/tests/unit/validation/test_proposals.py python/tests/unit/validation/test_credential_store.py python/tests/unit/validation/test_share_loot_cli.py python/tests/unit/core/test_bloodhound.py` → **62 passed**, 2 pytest configuration warnings.
- `PYTHONPATH=python python3 -m purplesploit.validation.cli ioc` → 25 selected, 25 registered, 25 recipe verified, **0 IOC certified**, gate open. This is a separate broader certification gate; v1 must not claim all 25 techniques proven.
- Earlier live reviews under `docs/reviews/` cover individual AD and share actions. None is evidence that the exact combined v1 entry command, background mounted-root search, export, and manual rescan has passed as one operator workflow.
- No implementation was changed by this audit. Existing unrelated untracked files at the repository root were left untouched.

## Decision

Build and certify the operator workflow in the order in `docs/plans/PLAN-OPERATOR-V1-SCAN-30NOV2026.md`. Do not begin automatic hopping, a release, or a claim of full technique certification from this audit.
