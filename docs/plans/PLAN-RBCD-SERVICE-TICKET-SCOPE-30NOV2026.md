# Host-bound service tickets in the operator chain

## Observed defect

RBCD and GenericAll/RBCD recover a `cifs/<host>` service ticket. The shared
credential adapter currently stores its cache as `auth_scope=domain`, so an
automatic rescan may offer it to LDAP, BloodHound, or another host. The ticket
does not authorize those destinations. The owned-lab CA-computer handoff now
proves ticket-backed SMB on one host, making this limitation observable.

## Work packages

1. Mark S4U and forged service-ticket captures `auth_scope=service` with the
   actual SPN class and host in `auth_service` and `auth_host`. Keep TGT captures
   domain-scoped. Reject malformed service entries and accept only cache
   material for that scope.
2. Carry the class and host bound through `--as-cred`, manual `discover/run`, and the
   automatic frontier. Suppress domain-wide recon and graph collection for a
   service ticket. Permit only an explicitly compatible successor on the
   issuing service and host; reject a different host before tool dispatch.
3. Prove SMB `SHARE-LOOT` as the first service-ticket consumer. Resolve the
   target transport address while retaining the FQDN SPN when the operator
   supplies a DNS server. Reject NFS and multi-host use under this ticket.
4. Remove the original getST cache after capturing its bytes and using it for
   the terminal check. The private credential store then owns retained access;
   `--proof-only` can discard it with the run.
5. Exercise negative scope cases, the valid same-host CLI route, and external
   cleanup. This certifies one compatible handoff, not every service-ticket
   consumer or every RBCD target.

## Exit check

The CA-computer → GenericAll/RBCD → SMB SHARE-LOOT path runs through ordinary
operator commands with one stored host-bound ticket. The second command's
receipt proves target access; another host and a domain query are rejected
without using the ticket. Public artifacts contain no bearer bytes, and the
fixture restores its ACL/RBCD baseline.

The owned-lab replay and independent score are recorded in
`docs/reviews/IOC25-GENERICALL-SERVICE-TICKET-SHARE-LIVE-30NOV2026.md`.
