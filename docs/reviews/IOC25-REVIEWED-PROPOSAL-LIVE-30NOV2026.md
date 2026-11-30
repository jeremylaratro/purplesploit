# Separate-command reviewed proposal proof

An owned GOAD lab credential previously gained by the bounded PASSWORD-SPRAY
executor was selected from its private credential store. From `net0srv`, the
operator ran a read-only `discover --proposals --as-cred 0` scan locally in the
Kali container against one in-scope ESSOS host. No SSH hop or exploit was used
during the scan. It returned 61 technique rows (11 viable, 35 unknown) and
three reviewable proposals. The candidates were ESC8, SHARE-LOOT, and
SIGNING-RELAY. Unknown, incomplete, and unverified candidates got no proposal.

The printed SHARE-LOOT command was run as a separate CLI invocation with its
stable proposal ID `b53c9f2ff07019278331`. Acceptance loaded the 0600 proposal,
matched domain, DC, stored identity, technique, and host, and repeated the
read-only prerequisite probe against the bound host. It then executed the
non-mutating SMB inventory. The public receipt reports `complete=true`, six
shares discovered, four listed, two access-denied administrative shares, and
42 inventoried files. Its own coverage flag is `complete=false` because those
two shares were denied; this proof establishes a working scan-to-run handoff
and the reachable-share inventory, not full-share coverage or a credential
gain from this SHARE-LOOT run. No typed credential was produced on this hop.

The proposal directory was owner-only (mode 0700, with an inherited setgid
bit); each proposal file was mode 0600. A secret-absence check over the scan
output, run output, receipt, and three proposals found no stored password.
The proposal system's changed-identity, stale-evidence, tampering, unknown,
incomplete, and unverified cases have focused tests. The full validation
suite passed 2,003 tests locally; PR CI passed Python 3.10–3.13 and the
security/build jobs before this evidence note was added.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/password-spray-live-20261130-r2/`.
The read-only scan output SHA-256 is
`41475782cc8f70c92a0e85abca10bbdeeb430610315b6e3c4386091b0c203a7d`;
the separate run output SHA-256 is
`13a5447772940c19b977eab397524c502fb48b5711dc1a52d18acb44a0907ba2`.

This one-hop proof does not certify all 25 techniques, the full compatible
pair matrix, or the automated per-edge review flow. Those IOC gates remain open.
