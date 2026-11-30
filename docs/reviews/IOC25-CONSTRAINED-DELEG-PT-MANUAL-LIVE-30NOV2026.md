# IOC25 Constrained Delegation manual proof — 30 November 2026

## Operator sequence

The operator supplied a scoped domain, DC, target, and a credential privately
loaded from the owned lab's source configuration. No lab account, address, or
password is embedded in the product code.

1. `purplesploit validate discover ... --as-cred 0 --proposals` found the
   credential's actual `msDS-AllowedToDelegateTo` value and protocol transition
   bit through LDAP. It offered a separate proposal with the exact CIFS SPN,
   delegation principal, and target host bound to the scoped host.
2. `purplesploit validate run CONSTRAINED-DELEG-PT ... --proposal <id> --yes`
   rechecked those LDAP facts, requested an S4U service ticket, and authenticated
   to SMB with that ticket. NetExec attempted a fresh TGT and failed; the
   Impacket SMB client consumed the issued service ticket and listed shares.
3. Purplesploit privately ingested the service ticket as a CIFS credential
   scoped to that host. A fresh `discover ... --as-cred 1 --proposals` recognized
   the service scope and offered `SHARE-LOOT` on the same host.
4. A separate `run SHARE-LOOT ... --as-cred 1 --proposal <id> --yes` consumed
   that ticket and returned a positive share-inventory fact. The crawl listed
   `NETLOGON` and `SYSVOL` and partially inventoried `ADMIN$` before its
   deadline. It found no independently usable credential.

The final receipt at
`validation/ioc25-constrained-deleg-20261130/session-bound/receipts/CONSTRAINED-DELEG-PT.json`
has `complete=true`, `authn_success.ok=true`, and positive `getST` and
`impacket_smb_access` steps. The independent `ad-lab-harness` scorer reported
`proved=1`, `not_proved=0`, `inconclusive=0` in `scored.json`. The credential
store and ticket are private research artifacts; public receipts contain no
credential values. The follow-on receipt is
`validation/ioc25-constrained-deleg-20261130/session-next/receipts/SHARE-LOOT.json`.
Its share-inventory fact is positive, but coverage is partial and the lab
harness scored it `not-proved` against the harness's specific vulnerable-share
truth. This is an observed credential handoff, not certification of that
SHARE-LOOT target.

## Product correction

The previous synthetic proposal had no SPN selectors and defaulted to a CIFS
SPN derived from the scoped IP. The new LDAP candidate binds the observed CIFS
SPN to a scoped target; the precondition probe rejects an SPN, principal, or
host that no longer matches LDAP. The executor normalizes bare NT hashes for
Impacket, protects the ticket file with mode `0600`, and verifies SMB through
Impacket when NetExec cannot use a service-only cache. The fallback requires a
successful share-list transcript with an IPC share; process exit alone is not
proof. Its transient command file is removed.

## Limits

The credential is a service ticket for one CIFS host, so subsequent techniques
must accept that service and host scope. It does not grant a reusable password,
NT hash, or domain-wide TGT. The controlled lab proof certifies this individual
technique and the scan-to-ticket-to-rescan handoff; it does not certify all
IOC25 techniques or arbitrary four-hop chains. The original NetExec failure is
retained as `failed-nxc-receipt.json` in the research artifacts.

## Verification

- Focused tests: 93 passed.
- Full validation suite: 2,177 passed.
- Independent scorer: Constrained Delegation proved 1/1; follow-on share
  inventory not proved against the harness's vulnerable-share facet.
- Runtime product diff checked for lab names, addresses, and credentials: none.
- Seventeen public outputs/proposals/receipts inspected against private credential
  values: zero matches.
