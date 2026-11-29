# ADCS inventory operator CLI proof — 29 Nov 2026

The installed `purplesploit-validate adcs-inventory` command ran a read-only
Certipy `find -stdout` against the owned lab's DC using a low-privilege lab
account. It returned `status: complete`, one CA, 40 templates, and six
templates with explicit ESC markers. The
normalized output included the current Enrollment Agent findings for `ESC3-CRA`
and `ESC2`. No template request or directory mutation occurred.

Evidence:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-inventory-cli-20261129/adcs-inventory.json`
(SHA-256 `1592f6fbeac0086f12a71872230faff3c876771d5a339fa7c74cff8fc94c984e`).
The artifact contains no raw tool transcript and matched zero known lab
passwords. A failed or partial read is classified as `inconclusive` by the
module's tests. The exact mind-map Certipy enumeration command `adcs/0/2` is
now mapped to this operator module. Other enumeration tool spellings remain
unmapped; this claim does not imply they were run.
