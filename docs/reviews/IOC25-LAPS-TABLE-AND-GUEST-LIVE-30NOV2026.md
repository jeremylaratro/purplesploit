# LAPS live parser and Guest-fallback check — 30 Nov 2026

Historical negative run. A later disposable fixture proved the full CLI and
stored-credential handoff; see
[IOC25-LAPS-POSITIVE-FIXTURE-30NOV2026.md](IOC25-LAPS-POSITIVE-FIXTURE-30NOV2026.md).

The owned ESSOS lab returned Impacket 0.13.1's fixed-width LAPS table. The
header has multiword `LAPS Username`, `LAPS Password`, and `LAPS Password
Expiration` columns. The previous whitespace-token parser selected a token
from the expiration timestamp, then tried it as the local password. The CLI
also passed a host FQDN to Impacket's `-computer` filter; the lab query yielded
no row until the short AD computer name was used. The executor now exposes a
`computer_name` parameter derived from a DNS hostname, with an explicit
override for IP targets, and parses the table by two-space column boundaries.

A separate local-login check found that this lab maps an invalid local account
to Guest while NXC still emits `[+]` and exit code 0. That marker cannot prove
local administrator access. LAPS now requires the explicit `(Pwn3d!)` marker
for its terminal fact. A disposable local account used to test this behavior
was removed; authenticated SAMR enumeration found it absent afterward.

The patched ordinary `validate run LAPS` CLI read the real attribute and
extracted a password, but the local-admin login still failed. The receipt has
`laps_read.ok=true`, `local_login.ok=false`, `complete=false`, and a negative
terminal fact. The independent harness verdict was `inconclusive`. Thus this
change fixes the observed command and parser errors, and closes the Guest false
positive, but **does not certify LAPS**. A controlled fixture with a working
local LAPS password and later-use check remains necessary for IOC25.

The public CLI output and receipt contain neither the operator credential nor
the recovered LAPS password. The private credential store created for the
diagnostic was removed.

Evidence roots under the owned-lab campaign's `validation/` directory:
`laps-table-diagnostic-20261130/` and `laps-table-patched-20261130/`.

- Patched receipt SHA-256: `9d89e50ab8c8bc9daa3fc63e0e4341159b0a6ad28e57e132ef329dca3d06e6ad`
- Independent score SHA-256: `bc110e251cf85e9328c8b7348184ff18db98631483afd5798705f957377eb8f9`
- Guest fallback check SHA-256: `b1976f0a42afb13dac2866c90dfc8c6b90b4d89c5eedd8beca1509ffeea0d749`
- Fixture cleanup check SHA-256: `f9cf9df122e7764f0d1696918f89d260c9729660c89d20885d8e94b78eac6a44`
