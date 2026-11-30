# Kerberoast: separate scan, execution, and rescan

An owned-lab service-account fixture had a unique SPN and a password present
in the installed wordlist. The fixture started with only a low-privilege
password in an isolated private credential store. A fresh Purplesploit scan
found the SPN account and offered a bound `KERBEROAST` proposal. The operator
ran that proposal in a separate CLI invocation. The executor obtained the
service ticket, cracked it, and independently authenticated as the target;
the receipt has `terminal_fact.kind=authn_success` and `ok=true`.

The run added one password entry to the private store (`source_technique` is
`KERBEROAST`, `auth_usable=true`). A third, separate CLI invocation selected
that entry and completed an authenticated rescan as the gained identity. The
store file remained mode 0600. None of its values appeared in the three public
scan/run/rescan outputs. The fixture account was removed afterward and a
separate directory query confirmed its absence.

This is a controlled positive case for the manual operator boundary. The
ordinary SPN account tested earlier produced a ticket but its password was not
in the stock wordlist. The existing independent harness truth facet omits the
temporary fixture account, so this run has no independent harness score. It
does not certify every failure, retention, or pairwise case for `KERBEROAST`.
No fixture identity, address, SPN, or password is embedded in product runtime.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-kerberoast-fixture-20261130/`.
SHA-256: scan `2a61b34718595901d17a69c9bb670b52d127a5d0c5b63055e0b6750efbaafd24`,
run `fbffad24fc737afd4a25ed0d4aa2411d6a1385dda94fa3148dd142e8d18482bc`,
rescan `80f8a6cd2dbaec7e9c211a1860f472db3f1e456bd5876863d5d276b18118b626`.
