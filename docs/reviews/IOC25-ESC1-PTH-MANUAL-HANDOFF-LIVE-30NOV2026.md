# IOC25 manual ESC1 → pass-the-hash handoff

An operator on `net0srv` used the Purplesploit CLI in the owned GOAD Kali
container. The existing low-privilege credential was selected from a private
store. A read-only scan, with the CA and vulnerable template learned from the
lab's ADCS inventory, returned a determined viable `ADCS-ESC1` proposal.
The printed command bound the host, public selectors, source identity,
SMB transport, and `--retain-access` choice, and carried the external
credential-store path.

The separate accepted ESC1 command issued the certificate, authenticated by
PKINIT, and authenticated to SMB with the resulting ticket. Its receipt reports
`complete=true`, `terminal_fact.ok=true`, and retained, clean mutation state.
The private store then contained an NT hash, PFX, and ccache from ESC1. A later,
separate `discover --as-cred 1 --proposals` selected the gained administrator
hash and returned a determined viable `PASS-THE-HASH` proposal. The operator
ran that printed command; its receipt reports a successful NT-hash SMB login
and local administrator access on the in-scope DC. This is a live two-technique
manual scan → execute → ingest → rescan → execute handoff, with a different
technique providing the later-use check for the ESC1 product.

The first diagnostic runs reached certificate issuance and PKINIT but failed at
NetExec because the container user's `HOME` was `/`, causing a permission
error on `/.nxc`. Those runs verified key-material cleanup and reported CA
database revocation follow-up advisories. The successful run used a writable
operator home. It deliberately retained the new credential and certificate
for subsequent authorized use; the CA request record also remains. The public
scan/run/rescan outputs contained none of the private store's credential values,
and proposal files were mode 0600.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-esc1-retain-20261130/`.
SHA-256 values, in scan/run/rescan/PTH-run order:

- `657854e63d420fb63731dbdefa470532613243855a8fbc5a6018fb068e5a36c0`
- `200961bf95a1ec957133907b4b117588a52fd805bbbe7a0c1fa8f77a4e705021`
- `a617984a23958d81f0f5fb0600cc2cfb3fcdfe0acead8ca8e2391f3b5349877e`
- `40ef9172be0d396589b27e5cd51b18950b6005f56f240c1049bd57c2de0bbb90`

This proves the observed compatible pair and manual operator boundary. It does
not certify all ESC1 targets, every PTH variant, or the 25-technique IOC gate.
