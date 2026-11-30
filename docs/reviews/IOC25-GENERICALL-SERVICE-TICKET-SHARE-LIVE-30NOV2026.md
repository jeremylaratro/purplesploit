# GenericAll/RBCD service ticket to SMB share inventory — live operator handoff

On the owned AD lab, a disposable low privilege account started with a
WriteDACL-only grant on the computer published by the CA. An ordinary
`ADCS-ESC5-CA-COMPUTER --retain-access` CLI command granted that account
GenericAll. A separate ordinary `GENERIC-ALL` CLI command selected the stored
account, ran the RBCD pivot, proved ticket-backed SMB access, and verified its
RBCD/computer rollback. The resulting private credential store contained a
`ccache` with `auth_scope=service`, `auth_service=cifs`, and the exact CA DNS
host in `auth_host`; the original getST cache had already been removed.

A third, separate `SHARE-LOOT --as-cred <index>` command used the retained
ticket on that host. It listed the `all`, `CertEnroll`, and `public` shares. The
receipt marked `ADMIN$` partial at the configured entry bound and left `C$`
and `IPC$` not crawled; it did not claim full share coverage or credential
discovery. The independent AD harness scored that exact CLI receipt
`proved: 1`, `not_proved: 0`, `inconclusive: 0`, using the reviewed host truth
facet. A separate wrong-host CLI command returned no steps and
`service_ticket_target_unsupported` before network dispatch.

The fixture's final directory read verified the original CA-computer ACL and
RBCD baseline, removal of the temporary computer and users, and removal of
the private credential store. Public transcripts and receipts contained none
of the fixture passwords. The first share attempt used a test interpreter
without the Impacket module and therefore could not connect; the successful
ordinary CLI invocation used the lab's AD tools environment with Impacket.
The Kali release inventory includes Impacket, but clean-package qualification
remains open.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc5-ca-computer-live-20261130/run-u4__nfid/`.

| Artifact | SHA-256 |
| --- | --- |
| ESC5 receipt | `686fc955b94b4f8f2c45d51fd8530efb6b69d9441744fb4119be77dac4549860` |
| GenericAll receipt | `a626a56aa9825ab5ddb82356c8870261cf515eecc919dc026ed2136286b63477` |
| SHARE-LOOT receipt | `8fb359625b73c3816207132894574f726026da812fe1ebeb3bb5678c21398c6d` |
| Independent share score | `c872e003e1a4c1281289e41b13bd19a820f66107171493ff77d0ef6304a836d2` |
| External state check | `dd7e42fd017dd820d009a423596e5d572d0ca6ad36916d8d6461b536766f0de8` |
| Wrong-host transcript | `0f9ba3dab55e3b1d42b62e4635744a6eeed1d39d6d148063d695fac1731dca69` |

This reviews one compatible `GENERIC-ALL → SHARE-LOOT` IOC25 pair under the
observed conditions. It does not certify all service-ticket consumers, all
hosts, the full IOC25 matrix, or ESC5 RPC/DCOM control. Lab-specific fixtures
are confined to the research area; product authentication scope is supplied
by the captured SPN and operator configuration.
