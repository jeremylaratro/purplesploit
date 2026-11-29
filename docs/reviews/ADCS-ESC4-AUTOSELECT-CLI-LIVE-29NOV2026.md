# ESC4 automatic selection through operator CLI — 29 Nov 2026

The installed `purplesploit-validate autopwn --execute` command started with a
low-privilege owned-lab account, an explicit DC/CA host and domain fence,
BloodHound rescan, `--prefer-technique ADCS-ESC4`, and a two-hop budget. It
received no ESC4-specific CA, template, impersonation, or proof-host selector.
Certipy's current vulnerable view identified one published template with an
explicit ESC4 writable-permission marker for that identity. The engine selected
it, ran `ADCS-ESC4 → DCSYNC`, rescanned under the gained identity, and reported
`goal_reached: true`.

The ESC4 executor independently saved the original template configuration,
restored it after the certificate-backed access proof, and saved a fresh
post-restore snapshot. The two JSON objects are equal. No `.key`, `.pfx`, or
`.ccache` file remained. The private credential store was cleared to zero
entries, and nine public evidence files matched zero known lab passwords.
The CA issuance record remains a revocation follow-up.

The independent harness scored both CLI outcomes `proved: 2`,
`not_proved: 0`, `inconclusive: 0`, recall and precision 1.0. It scored copies
with only the reviewed host IDs added (`srv03` for the CA, `dc03` for the DC),
since the raw CLI receipts name DNS and IP targets. The original receipts
remain unchanged.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-esc4-autoselect-20261129/`.

| Artifact | SHA-256 |
| --- | --- |
| Original `report.json` | `d61a1984daf3dd7fe90a29b2df97d834e8196ee72996c910370d1dc7dc494a3d` |
| Original ESC4 receipt | `05db7290f9f6a05bae286fa50b3ab898edc73ab72ca584bb4a6b81f0ccfbd947` |
| Original DCSYNC receipt | `e38673f787c3d0817ba88f46df68a781621ca1f432ae9dbbc4142a7def1cedd0` |
| Scored `score.json` | `13459ff3b927658b4e08567e47dbd32b8b9e7fc4486b08c6bfd32d9bed9280bd` |
| Append-only audit | `d93ecc41ce26387dacc8de0a272dd3046fe683adb76f6443897be7fb5b9e2676` |

The exact mind-map concept `adcs/3/1` (write privilege over a template) is now
mapped to this registered executor. The older Certipy `-save-old` and
`-configuration` command spellings remain unmapped; this run used the installed
Certipy 5 command flags. The ADCS ledger is 36 implemented, 8 partial, 30
unmapped out of 74; the full index is 53 implemented, 13 partial, 641 unmapped
out of 707. This is one selector-free two-hop path, not a proof that every
technique is automatically chainable.

## NFS secret-search handoff

A second installed operator CLI run began with no configured credential. A
temporary `.env` on the owned NFS export supplied a low-privilege lab account.
With `--share-protocol nfs`, the same explicit fence, BloodHound rescan,
`--prefer-technique ADCS-ESC4`, and a three-hop budget, the engine executed
`SHARE-LOOT → ADCS-ESC4 → DCSYNC` and reported `goal_reached: true`. All three
terminal receipts were complete and positive. The original and post-restore
ESC4 template snapshots were equal again. The independent harness scored the
ESC4 and DCSYNC receipts `proved: 2`; the transient NFS fixture has no reviewed
GOAD truth facet, so its positive receipt was inspected directly and excluded
from that score.

The NFS fixture was removed in the driver's `finally` cleanup. The private
loot store was removed, the credential store was cleared to zero entries, no
`.key`, `.pfx`, or `.ccache` file remained, and ten public evidence files matched
zero known lab passwords. The CA issuance record remains a revocation
follow-up.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-nfs-esc4-autoselect-20261129/`.

| Artifact | SHA-256 |
| --- | --- |
| Original `report.json` | `c8f8333a4edaa1cb0b52c0f5905ee7e398961b2f33773a3526575c74e0dc6b9f` |
| Original SHARE-LOOT receipt | `5dc2f3971731c1cec8291f21f3aa9535ad837786c6dec4bc265022b9767fcea3` |
| Original ESC4 receipt | `dea6c0ae83545d9061626a2e8fecf100a3048210466d5bb5796e8a2445804c13` |
| Original DCSYNC receipt | `e38673f787c3d0817ba88f46df68a781621ca1f432ae9dbbc4142a7def1cedd0` |
| Scored `score.json` | `13459ff3b927658b4e08567e47dbd32b8b9e7fc4486b08c6bfd32d9bed9280bd` |
| Append-only audit | `e454aa2fd09cfcd9d9fa93867e8ead86bbc2706aad2a8b0250cd8bbc2f6347c7` |
