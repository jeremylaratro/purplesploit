# PLAN-003 CERTIFRIED GOAD live check — 29 Nov 2026

Historical negative run. A later low-privilege CLI and composed-chain proof is
recorded in [CERTIFRIED-LOWPRIV-LIVE-30NOV2026.md](CERTIFRIED-LOWPRIV-LIVE-30NOV2026.md).

The owned GOAD ESSOS low-privilege `khal.drogo` identity created `pscert29nov$` with the `meereen.essos.local` DNS name and obtained a Machine certificate from ESSOS-CA. Certipy PKINIT returned failure, so the CERTIFRIED terminal did not hold. The independent proof scorer marked the receipt `inconclusive`; this is not a successful exploit proof or a finding that the CA is patched. A certificate was issued, and the executor destroyed its local PFX and ticket cache.

The live rollback exposed a separate defect: Certipy 5.1.0 prompts for deletion confirmation, while the executor supplied no stdin. It therefore exited without deleting the computer. A second deletion attempt with confirmation showed that the creating account lacked delete rights. The owned GOAD Domain Admin then deleted the test computer; a subsequent Certipy LDAP read returned `Could not find user 'pscert29nov'`. The code now supplies the confirmation response and recognizes Certipy's observed success marker. It still reports rollback unverified when the operator lacks delete rights.

Evidence is under `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-live-20261129-certifried/`. The receipt reflects the initial dirty result. The separate cleanup script and this record document the later confirmed removal. No certificate or ticket-cache file remains in the evidence directory.
