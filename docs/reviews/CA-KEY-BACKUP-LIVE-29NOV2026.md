# CA signing-key backup: owned-lab operator proof

The installed `purplesploit validate` entry point ran the new `CA-KEY-BACKUP`
executor against the owned lab's CA. The run used an explicitly supplied CA
host/configuration and an authenticated account. No lab host, domain, account,
CA name, or credential is embedded in the executor or chain routing.

## Standalone operator run

The CA-side preflight found Certipy's `Certipy` service, `Windows\Tasks\Certipy`
directory, and `Windows\Tasks\certipy.pfx` file all absent. The executor invoked
`certipy-ad ca -backup`, validated that the returned PFX contained a certificate
and private key, attempted remote cleanup, and independently read back all three
artifacts as absent. The command exited 0 with `complete=true`; all four receipt
steps succeeded and `mutation.rollback.verified=true`. A separate WinRM read
afterward again returned `(service=0, directory=0, file=0)`.

Evidence: `validation/ca-key-backup-cli-00d2b144e7/` under the owned-lab
research campaign. It contains the public operator report and proof receipt.
The two files contain no lab password and no PFX, P12, or cache file.

## Two-edge CLI chain

The same `purplesploit validate chain` command family, with the operator's
`CA-KEY-BACKUP.ca_config`, `GOLDEN-CERT.user_sid`, and target selectors, ran:

`CA-KEY-BACKUP → GOLDEN-CERT → S_persistence`

The chain exited 0 with `reached=true`, `clean=true`, and both technique receipts
complete. `GOLDEN-CERT` consumed the private PFX capability produced by the
backup; no `--ca-pfx-file` was provided. It forged a certificate for the
operator-selected principal, obtained a PKINIT ticket, and confirmed
ticket-backed administrative SMB access to the selected domain controller.
Another separate WinRM read found the CA service and files absent. The public
chain report contains no password or bearer file, and no PFX/P12/ccache remained
in the research output directory.

Evidence: `validation/ca-key-backup-chain-d8e6fa411c/` under the same research
campaign. This is a live lab proof of a two-edge handoff. It does not imply
that every other ADCS item or arbitrary technique pair is implemented.

## Portability and scope

The CA backup requires local service-control and file access on the selected CA
server, working WinRM for preflight/cleanup, and the operator's explicit risk
acceptance. If the fixed Certipy service or backup paths exist before the run,
the executor refuses to operate so it cannot remove someone else's artifacts.
If cleanup cannot be independently verified, it emits no key capability and
marks the run dirty. The private key survives only in an in-memory handoff and
a temporary mode-600 file whose lifetime follows that capability.

The command semantics and fixed remote artifact names were checked against
[Certipy's CA backup documentation](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
and the installed Certipy 5.1.0 implementation before this proof.
