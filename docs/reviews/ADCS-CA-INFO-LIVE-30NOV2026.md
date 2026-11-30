# Read-only CA information CLI proof — 30 November 2026

The ordinary `purplesploit validate adcs-ca-info` command used a low privilege
owned-lab account selected from the private credential store. RootDSE supplied
the forest Configuration naming context. A bounded authenticated directory
query returned one Enrollment Services CA and all 18 published-template values.
The CLI exited zero with `status: complete`. A separate `ldapsearch` base read
of that CA object independently confirmed the object class and matched all 18
template values. Neither command changed AD.

The research-only proof script and public artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-ca-info-live-20261130/run-sk1y3iyy/`.
The temporary credential store and LDAP password file were removed. The proof
script checked that the known lab password does not occur in the public report,
transcript, or external-check record.

| Public artifact | SHA-256 |
| --- | --- |
| `adcs-ca-info.json` | `e0cc4d2a4dc1ec7c11af4e4dcb70d7ad413ba436c5c3e4e8e0f44118329ee2e3` |
| `cli-transcript.txt` | `d06f70db24bff17b53e24eeabfe32ad78e125ce53ee9971d0c4dcdbc0b562e03` |
| `external-check.json` | `63e893928c36183c678204714e26ce7e0f66c03ec5a3b1d3d1c42a914c7c1c2a` |

This implements the Orange map concept item `adcs/0/6` through a distinct
operator module. The new ledger is ADCS 54 implemented, 2 partial, 18 unmapped
out of 74; the full map is 71 implemented, 7 partial, 629 unmapped out of 707.
Exact Certutil and Certify command alternatives remain unclaimed. This read
proves CA publication information on the observed lab, not CA control or ESC5.
