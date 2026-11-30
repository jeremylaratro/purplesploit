# IOC25 LDAP candidate handoff and ASREP live proof

From `net0srv`, the operator ran the new Purplesploit code in the owned GOAD
Kali container with a stored low-privilege credential and the DC in scope.
The read-only scan supplied no account selectors. LDAP object rows produced
one viable ASREP proposal and one viable Kerberoast proposal. Each had a
separate, copyable `purplesploit validate run` command with its public
principal bound in a private proposal. A stricter row parser was checked by
a later rescan and produced both proposals again.

The operator ran the ASREP command in a separate invocation. Hashcat crashed
in this Kali image's OpenCL backend, so the executor used its John fallback.
The receipt has successful roast, crack, and reauthentication steps, with
`complete=true` and `terminal_fact.ok=true`. The independent
`adlab.score_proof` harness scored the receipt **proved** against the reviewed
GOAD truth facet. Purplesploit ingested the recovered password as credential
index 5. A separate `discover --as-cred 5` invocation authenticated and
produced the next candidate scan. Public scan, run, receipt, rescan, and score
files contained none of the credential-store values.

The Kerberoast command obtained a roast hash; John loaded it but did not crack
it with the stock Kali wordlist. Its receipt is incomplete and is not counted
as a proved credential hop. This is an observed password-strength limitation,
not a successful Kerberoast terminal proof. The parser and executor have unit
checks for multiple candidates, malformed rows, scope fencing, fallback, and
private hash-file permissions. This review does not close the 25-technique
certification gate.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-observed-multi-20261130/`.
SHA-256: initial scan `2f00e072583442a5213f4133b9e021c6c232f270358c1879a7d1715ad1bd84f6`,
ASREP run `13ec6d0db6cdf0c8b0baca1963f7f6675b3b21f7242042c686e39eae9d3d681d`,
ASREP receipt `0d84f16c7cf084ee613f9d5ac5bc4fae8f04a8780096543b36064f958ecf9d58`,
independent score `b925a32432e60f976cf66d22403af0b20cd6943c4deb80727ff76d3b66fa5d4e`,
manual rescan `fd88c6ce78112ca7306ff18e339b67a0c5a64b861c6d0de04f1936167a0631d0`,
Kerberoast run `6eb2fd5aa0bdbbcb3ccb9b05045f79e7bfcfbb1786e379bbe3ab32f8a15dcf6c`.
