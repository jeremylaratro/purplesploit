# Golden Certificate auto-SID live review

The installed `purplesploit validate chain` route in the owned lab ran
`CA-KEY-BACKUP → GOLDEN-CERT → S_persistence` without a
`GOLDEN-CERT.user_sid` parameter. The second receipt shows a successful
`resolve_user_sid` LDAP step, certificate forge, PKINIT, and ticket-backed
administrative access. The CLI returned zero; the chain reached its goal and
reported clean teardown. The first receipt independently verified CA backup
artifact cleanup. No PFX, P12, or ccache file remained under the run directory.

Public evidence: `validation/golden-cert-autosid-20261130/run-3a7ccc9e6f/`
in the owned-lab research campaign. The source branch was copied into the lab
tool container for this operator run. Credentials were loaded from an existing
private store in the lab; they were not placed in source, argv logs, or the
public report.

The LDAP result must contain one object response, the exact requested
`sAMAccountName`, and a full SID before forging. A failed read does not
substitute a guessed RID. The override remains available to an operator with
an independently known SID. This closes the SID requirement for the map's
abbreviated forge command (`adcs/4/4`). It does not expand ESC5, ESC14, or
alternate ADCS tooling coverage.
