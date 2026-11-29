# PLAN-003 BloodHound identity rescan live check — 29 Nov 2026

`autopwn --execute --bloodhound-rescan` collects fresh BloodHound ACL, Group,
and ObjectProps data for each authenticated identity before that identity's
candidate ordering. It uses the active password, NT hash, AES key, or private
Kerberos cache, and confines collection to the configured DC and DNS server.
The ZIP is imported from a private temporary directory and removed immediately.
A supplied `--bloodhound-zip` remains a fallback snapshot if a live collection
fails. Neither tool output nor archive content enters the public audit; only
`path_data_refreshed` or `path_data_unavailable` is recorded.

## Owned GOAD result

The PLAN-003 ESSOS run began without a configured credential. A temporarily
staged NFS `.env` supplied the real lab `khal.drogo` credential. Autopwn then
collected BloodHound data as `khal.drogo`, executed ADCS-ESC1, re-scoped to the
recovered Domain Admin identity, collected again as `daenerys.targaryen`, and
proved `S_DA` with DCSYNC. The three executed hops were `SHARE-LOOT`,
`ADCS-ESC1`, and `DCSYNC`. ESC1 rollback was verified. The public report has one
`path_data_loaded` event for the initial snapshot, two
`path_data_refreshed` events, and no `path_data_unavailable` event.

Evidence: `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-bh-rescan-goad-20261129/`.
`report.json` SHA-256:
`4d528cec5b7b20dcbb7ca537865752ef2f86d8e0b19900a72b78a1afd8f615cd`.
The transient NFS fixture, collection archives, credential store, and loot
store were absent after the run. No known GOAD password appeared in the public
evidence files.

This live proof used selected production probes for each hop. It proves the
identity rescan and chain execution, but does not establish that unrestricted
candidate discovery would choose these three hops or that every BloodHound edge
has an executable module. Current path ranking supports selected user takeover
ACLs and membership; other relationship types need distinct composition logic.
