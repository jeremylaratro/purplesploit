# ESC5 CA computer to GenericAll/RBCD: live operator handoff

The owned-lab fixture granted a disposable low privilege account WriteDACL,
and no GenericAll, on the exact computer object identified by the published
CA DNS host. An ordinary `purplesploit validate run ADCS-ESC5-CA-COMPUTER
--retain-access` invocation gave that **same account** a GenericAll ACE. A
separate directory read found the new ACE before the second command.

The operator then ran `purplesploit validate run GENERIC-ALL` with `pivot=rbcd`
and `--as-cred` selecting the same account. The executor confirmed the ACE,
created a disposable computer, wrote RBCD, obtained an impersonation service
ticket, and authenticated to the CA host over SMB. NetExec 1.5.1 resolved the
host through the supplied DNS server but silently failed its subsequent
Kerberos connection because the system resolver lacked that hostname. The
target-IP-aware Impacket SMB fallback used the ticket's FQDN service name and
listed the target's shares. The receipt's terminal fact is `ok=true`; a zero
tool exit alone was not accepted.

The fixture supplied a separate, same-domain cleanup credential because the
low privilege computer creator could not delete its temporary account through
Impacket. The second command verified RBCD removal and computer deletion. The
external fixture check then removed the retained GenericAll grant and its
WriteDACL seed, verified that the original CA computer security descriptor and
RBCD baseline were restored, removed both disposable users, and removed the
private credential store. The public transcript and receipts did not contain
the fixture passwords.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc5-ca-computer-live-20261130/run-if6juz1z/`.

| Artifact | SHA-256 |
| --- | --- |
| ESC5 receipt | `9b988a34315f177857653b70e53e86709af14470d983605f5a827dadd1c419af` |
| GenericAll/RBCD receipt | `327785b5f67a6b99263110b25c8e011a1820764e9f428374382d36502df041b2` |
| External state check | `8422e19735cce87ce735de8048ac85b629ee3babe48b120a81c2857196b9c5d9` |
| Private tool diagnostic | `84ed91f3fcf32688c00c8743d68f9a15e9f1b0b97152d8fa48aadf6329d8cf74` |
| CLI chain transcript | `56d92cbe983aa661eef452af6649bda85f8e7681eff52cda266791c4fa806a53` |

This proves one two-command, retained-control handoff on the observed CA
computer. It does not prove ESC5 RPC/DCOM control, that other CA hosts permit
RBCD, or every compatible technique pair. The full ADCS and IOC25 gates remain
open. No lab domain, host, account, password, or IP is embedded in product
runtime; fixture data remains in the research area.
