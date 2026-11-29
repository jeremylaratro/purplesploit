# ESC7 officer assignment CLI proof — 29 Nov 2026

The installed `purplesploit-validate run ADCS-ESC7-OFFICER` command completed
the ManageCA self-assignment path in the owned lab. It read an absent officer
role, added the current operator, read the role back, created and approved
pending request 76, retrieved the matching certificate, authenticated through
PKINIT, and proved ticket-backed DC access. It then destroyed the local key,
PFX, and ticket, removed the officer role, and read back its absence. The
receipt reports `complete: true`, a positive terminal fact, and verified
rollback. The recovered identity entered the normal typed credential path.

The stock CA lacked low-privilege ManageCA and ManageCertificates rights. A
temporary ManageCA fixture was added for this proof and removed after the CLI
run. The independent final CA ACL read showed both direct rights absent. The
private credential store was cleared, no `.key`, `.pfx`, or `.ccache` remained,
and three public output files matched zero known lab passwords. Request 76's
issued CA record remains a revocation follow-up; local cleanup does not revoke
that certificate.
The independent harness scored the public receipt `proved: 1`, with no
not-proved or inconclusive result.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-esc7-officer-live-20261129/`.

This proof used the operator CLI with a selected CA, template, and target
identity. It does not establish selector-free autopwn selection or portability
to a second lab. The new route maps the exact mind-map officer assignment
item `adcs/3/7`; together with the existing ESC7 paths, `adcs/3/5` is now
implemented. ADCS coverage becomes 33 implemented, 8 partial, 33 unmapped
out of 74.
