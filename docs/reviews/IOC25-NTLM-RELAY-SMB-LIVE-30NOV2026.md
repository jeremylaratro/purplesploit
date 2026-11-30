# IOC25 NTLM-RELAY SMB live classification

The owned-lab `smb_sam` executor ran against a member server whose SMB signing
is disabled, using the new routed framework listener. Two coercion sources
were tried with the ordinary executor and a low privilege account:

| Source | Listener observation | SAM result | Independent score |
| --- | --- | --- | --- |
| DC machine account | Authentication to the relay target succeeded; SAM RPC returned `rpc_s_access_denied` | No loot | Inconclusive |
| Target's own machine account | Authentication to its own SMB service was rejected | No loot | Inconclusive |

The current Impacket listener spells successful relay authentication as
`Authenticating connection from … against smb://… SUCCEED`. The executor's
older marker missed that form and misclassified the first result as a partial
signal. This change recognizes it as `action_denied` and distinguishes a
rejected authentication as `relay_auth_failed`.

To establish a positive proof, a disposable lab fixture temporarily added the
coerced machine account to the target's local Administrators group. It verified
the membership through SAMR before invoking the **ordinary** `NTLM-RELAY`
executor and removed the membership in `finally`. Exact group membership after
cleanup matched the pre-run baseline on repeated trials. No fixture names,
addresses, or privileges were added to product runtime.

The listener emitted four complete SAM records in its private output, although
this Impacket version wrote no `*_samhashes.sam` loot file. The executor now
accepts either a complete loot-file record or complete records in private
listener output after independent relay-auth-success and dump-start markers.
It stores the hashes with host-local scope. The normal operator CLI selected
the recovered local Administrator NT hash with `--as-cred` and ran
`PASS-THE-HASH` against the same host. NetExec proved a separate SMB login and
local-admin marker. The public receipts contain no password or hash, and the
private credential store and loot directory were removed after the test.

The independent `adlab.score_proof` harness scored both CLI receipts **proved**
(2/2, recall 1.0, precision 1.0). Recipe readiness is bound to the resolved
mode: a determined viable `smb_sam` candidate can be offered for reviewed or
automatic execution; `ldap_rbcd` remains unproved and ineligible. The
technique-wide IOC25 certification gate remains open until the remaining relay
behavior and full technique matrix are reviewed.

The lab-only driver, receipts, sanitized diagnostics, and independent scores
are under `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ntlm-relay-smb-20261130/`.
The reviewed receipts and score are `relay-cli-receipt.json`,
`pth-cli-receipt.json`, and `score-cli-handoff.json` in that research folder.
