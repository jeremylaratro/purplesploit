# v8.3.0 merge — exhaustive security review & remediation (09DEC2026)

The v8.3.0 web-console-unification merge (177 files, +12k) was consolidated onto `main`
under time pressure with a targeted security pass. A follow-up **line-by-line review of
the entire merged source diff** (`11cb1d3..c459f5c`), fanned out across 5 reviewer passes
over `services`, `registry`+`cli`+`ui`, `validation`, `modules/deploy`+`c2`, and
`modules`+`core`+misc, found **12 HIGH findings**. Each was verified against the code
before action. Status below; fixes shipped in **v8.3.2** with regression tests
(`tests/unit/test_merge_review_remediation.py`, plus `test_portal_compat_security.py` from
v8.3.1).

| # | Area | Finding | Status |
|---|------|---------|--------|
| c1 | `services/application.py` | Recovered hashcat `plaintext` left public (classifier miss) | **FIXED** — `SECRET_KEY_PATTERN` now covers `plaintext` |
| c5.3 | `core/framework.py` | Classifier missed `hashes`/`sam_hashes`/`ntds_hashes`/`lsa_secrets` → recovered secrets persisted in history | **FIXED** — same pattern broadened |
| c4.1 | `modules/deploy/script.py` | `REMOTE_PATH` → smbclient `-c` command injection (`;`,`!`) | **FIXED** — `_smb_upload_path` allowlists safe path chars, rejects separators/traversal |
| c4.2 | `modules/deploy/ligolo.py` | `LIGOLO_SERVER`/args → single-quoted PowerShell injection (SMBExec path) | **FIXED** — command line single-quote-escaped (`'`→`''`), matching the WMI path |
| c5.2 | `core/database.py` | `add_credential` UPDATE overwrote stored `password`/`hash` with `None` on a username-only write → credential destruction | **FIXED** — `COALESCE` keeps existing secret/connection values |
| c3.1 | `reporting/generator.py` | Report JSON exported credential `metadata` incl. `validation_materials` (AES/ccache/PFX) verbatim | **FIXED** — material stripped; only `material_types` presence exported |
| c3.2 | `validation/cli.py` | `creds add`/`clear` used a legacy store while runs used canonical `framework.db` (`creds clear` falsely "succeeded") | **DEFERRED** — real inconsistency, but runs and the `creds` CLI follow two different `--output`-vs-canonical store models; reconciling them (so both pick the same store) touches the whole store-selection contract and the creds test suite. Needs a deliberate design pass, not a one-line reroute. |
| c3.3 | `validation/credential_store.py` | First-label NetBIOS inference merged **distinct** domains and DELETED a row → credential loss/mixing | **FIXED** — merge skipped when the two rows carry conflicting secrets |
| c5.1 | `modules/utility/module_creator.py` | `CATEGORY`/`MODULE_NAME` path traversal + `OVERWRITE` could replace app files | **FIXED** — name allowlist + resolved-path containment check |
| c2.2 | `registry/adapters/aranum.py` | Secret-bearing evidence written `0644` before `chmod 0600` (TOCTOU) | **FIXED** — `_write_private_0600` creates at `0600` |
| c2.1 | `ui/commands.py`, `ui/command_mixins/utility_commands.py` | TUI web launchers forced `insecure` on loopback, ignoring an explicit secure request | **FIXED** — honor explicit `PURPLESPLOIT_SECURE` opt-in (insecure-by-default otherwise, per owner directive) |
| c2.4 | `registry/adapters/module_adapter.py` | Module-internal background (nmap `BACKGROUND=true`) escaped timeout/cancel via the registry, leaked detached scans | **DEFERRED** — background propagation is an intended, tested feature; the correct fix tracks the process handle / registers the background job for cancellation rather than disabling background. Deferred to avoid regressing the feature. |
| c2.3 | `registry/adapters/fleet_privesc.py` | Per-candidate transport fallback used the full timeout, not the remaining budget; abandoned daemon workers | **DEFERRED** — real resource/overrun issue; the fix threads a remaining-deadline through the fleet threadpool + worker cancellation and is being done in a dedicated follow-up to avoid a concurrency regression. Not attacker-exploitable secret/injection/data-loss. |
| c4.3 | `modules/c2/ligolo_pivot.py` | SSH-deployed ligolo agent uses `-ignore-cert` | **ACCEPTED** — standard ligolo-ng lab usage (self-signed proxy certs); authorized owned-lab scope. Noted for operators. |

## Verification
- All fixes land with regression tests that fail on the pre-fix code.
- Full `tests/unit` suite green at v8.3.2.
- Independent review verdicts and this remediation are reproducible from the bundles in
  `_archive/git-safety-bundles-09DEC2026/`.
