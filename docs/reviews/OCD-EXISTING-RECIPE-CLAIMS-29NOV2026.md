# Reviewed claims for existing recipes — 29 Nov 2026

This pass adds item-level claims only where the registered executor runs the
map's command family and has its own verified recipe. A command that is one
step of a larger recipe is claimed only when that recipe actually runs that
step. The claimed item IDs identify exact source rows in the pinned taxonomy.

| Item ID | Executor | Scope | Evidence in the recipe |
| --- | --- | --- | --- |
| `authenticated/4/1` | KERBEROAST | Implemented | `impacket-GetUserSPNs -request`, offline crack, SMB reauth |
| `delegation/3/1` | RBCD | Implemented | `impacket-addcomputer` with a controlled account |
| `delegation/3/2` | RBCD | Implemented | Full added-computer RBCD path with rollback |
| `delegation/3/5` | RBCD | Implemented | `impacket-rbcd -action write` with target/delegate binding |
| `delegation/4/3` | S4U2SELF | Implemented | `impacket-getST -self -impersonate -altservice` and service reauth |
| `admin/1/0` | SAM-DUMP | Implemented | `nxc smb --sam`, parsed local hashes, separate login proof |
| `admin/2/0` | LSA-DUMP | Implemented | `nxc smb --lsa`, parsed account secrets, separate login proof |
| `acl/1/1` | SHADOW-CREDS | Implemented | `certipy-ad shadow auto -account` with verified restoration |
| `acl/6/1` | GMSA-READ | Implemented | `nxc ldap --gmsa` with parsed hash and reauth |
| `persistence/1/0` | GOLDEN-TICKET | Implemented | `impacket-ticketer -aesKey` or `-nthash`, SID/domain, ccache reauth |
| `persistence/2/1` | SILVER-TICKET | Implemented | `impacket-ticketer -nthash`, SID/domain/SPN, service reauth |
| `persistence/8/0` | SAPPHIRE-TICKET | Implemented | `impacket-ticketer -request -impersonate -aesKey -nthash`, reauth |
| `dom_admin/0/1` | NTDS-DUMP | Partial | `impacket-secretsdump -just-dc` covers a DRSUAPI variant, not the unconstrained command shown |
| `persistence/6/1` | GOLDEN-CERT | Partial | `certipy-ad forge -ca-pfx -upn` with SID/CRL; no operator `-subject` setting |
| `persistence/7/0` | DIAMOND-TICKET | Partial | `impacket-ticketer -request` with one configured signing-key form; the map shows both key flags |

The table is a source-to-code audit, not a live proof of all 15 routes in every
lab. The registry's verified-recipe bit reports the executor's proof status;
the item scope reports how closely its command row is represented. ADCS-ESC5
remains a PKI-object ACL primitive. The separate CA-KEY-BACKUP executor now
covers `adcs/4/3` and `persistence/6/0` after an owned-lab CLI proof.
