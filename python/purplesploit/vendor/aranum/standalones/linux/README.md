# Linux standalone enumeration helpers

The scripts in this directory are read-only enumeration helpers for authorized
testing. Most can still be run directly; the recursive sweep reuses selected helpers
through the Linux battery rather than changing their standalone defaults.

## Sweep credential-evidence producers

`creds-hunt.sh` identifies credential-like content in readable artifacts, and
`key-harvest.sh` performs bounded extraction of complete readable private-key blobs.
Inside the battery they feed structured records to the sweep harvester. The harvester
validates those records, stores secret material in the local mode-600 store, redacts it
from ordinary artifacts, and treats every host-sourced credential as untrusted evidence
by default.

Use `--with-battery` on `aranum sweep`, `aranum local`, or
`aranumtoolkit/network/bulk-enum-linux.sh`; it is the intended entry point for this
integrated battery. The flag is opt-in, and the scripts do not write harvested material
to the enumerated host.
