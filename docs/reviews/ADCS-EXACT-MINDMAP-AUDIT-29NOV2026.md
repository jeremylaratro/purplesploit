# ADCS exact mind-map item audit — 29 November 2026

The pinned Orange Cyberdefense index has 74 ADCS rows. A command spelling is
an item, while an exploit technique may have several alternative command
spellings. This review binds 29 more rows to existing, verified executors;
it creates no new capability and does not mark the ADCS category complete.

## Claims added

| Rows | Scope | Executable behavior |
| --- | --- | --- |
| `adcs/1/0`, `1/1`, `1/5` | Implemented | ESC8 HTTP enrollment relay via ntlmrelayx, followed by Certipy PKINIT. |
| `adcs/2/0`, `2/3`, `2/4`, `2/8` | Implemented | ESC1, ESC2, and ESC3 certificate request paths, including enrollment-agent on-behalf-of request. |
| `adcs/2/9`, `2/10` | Implemented | ESC13 linked-group preflight, own-certificate request, and new ticket-backed access. |
| `adcs/2/12` | Partial | ESC15 agent-policy variant exists; the separate client-authentication policy variant is open. |
| `adcs/2/14`, `2/15` | Implemented | ESC15 agent-policy injection and on-behalf-of request. |
| `adcs/3/0`, `3/3` | Implemented | ESC4 writable-template change with independent original-configuration restore. |
| `adcs/3/5` | Partial | ESC7 ManageCA enable-template path exists; officer assignment and approve/retrieve path are open. |
| `adcs/3/9` | Implemented | ESC7 enable-template action, certificate use, and verified revert. |
| `adcs/4/0` | Partial | ESC5 NTAuthCertificates ACL control primitive exists; other PKI object paths are open. |
| `adcs/4/2` | Implemented | Golden Certificate forge with CA key, PKINIT, and target-bound ticket access. |
| `adcs/4/4` | Partial | Forge is implemented, but the operator must also supply a target user SID, which the map's abbreviated command omits. |
| `adcs/5/0`, `5/1` | Implemented | ESC6 CA SAN flag with certificate request and PKINIT proof. |
| `adcs/5/2`, `5/3`, `5/7` | Implemented | ESC11 RPC/ICPR relay via ntlmrelayx and Certipy PKINIT. |
| `adcs/6/0`, `6/4`, `6/6`, `6/8`, `6/13` | Partial | ESC9+ESC6 SAN SID path and ESC10 self-UPN Schannel path cover only a subset of the map's implicit-mapping cases. |

The earlier exact claims remain: `adcs/2/1` (ESC1 request), `adcs/4/3`
(CA-key backup), and `adcs/6/14` (ESC14 Scenario A, partial). All claimed
executors are registered and `verified_recipe=True`. Live evidence is recorded
in the corresponding ADCS and relay reviews; that evidence covers selected
paths on the owned lab, not every AD environment.

## Work still required

42 ADCS rows remain unmapped. Nine are enumeration or CA-information commands
without individual operator modules. Several other rows spell alternative
Certify, Rubeus, PKINITtools, or Certipy relay commands; the existing executor
paths do not automatically prove those alternatives. The remaining material
capability gaps are ESC15 client-authentication policy injection, ESC7 officer
and pending-request approval/retrieval, broader ESC5 PKI object control, the
map's ESC9/10 account-rewrite variants, and ESC14 Scenarios B–D / populated
mapping baselines. These need separate implementation and operator CLI proofs.

Item counts after this audit: ADCS 22 implemented, 10 partial, 42 unmapped;
overall 39 implemented, 15 partial, 653 unmapped out of 707. A partial or
unmapped row must remain visible to an operator and to the final completion
gate.
