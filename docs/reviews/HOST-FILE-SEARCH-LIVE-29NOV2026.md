# HOST-FILE-SEARCH owned-lab proof — 29 Nov 2026

The product runtime has no lab-specific target, path, account, or password.
This proof used an owned GOAD domain controller and a temporary `.env` fixture
under a randomly named `C:\Users\Public` directory. The fixture held a named
lab account/password pair from the lab configuration. No value is reproduced
here or in the public receipt.

The operator entry point `purplesploit validate run HOST-FILE-SEARCH` was
invoked in the Kali test container with explicit host, directory root, scope
bounds, `--yes`, and `--allow-destructive`. Result: exit 0, `complete=true`,
`read=true`, `reauth=true`, `partial=false`, one authenticated account. The
public stdout had neither the password nor the fixture path. A separate WinRM
check verified the fixture directory was deleted after the run. The validation
artifact is under the PLAN-003 research campaign's
`validation/host-file-search-20261129-a4639e2601/` directory.

The full read and login path justifies `verified_recipe=True` for this bounded
transport and fixture. It does not prove every WinRM account can read every
host directory, nor that arbitrary file contents yield AD credentials.
The production autopwn test uses the registered executor to produce a typed
credential, rescans as that identity, and reaches the real DCSYNC terminal
through the generic loop. That second hop is a test fixture, not a live GOAD
two-hop proof for this particular producer.
