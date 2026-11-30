# ESC5 CA computer object control

`ADCS-ESC5-CA-COMPUTER` checks a published CA's AD computer object and proves
a new GenericAll grant on that exact object. It reads the forest's Enrollment
Services record, binds its DNS host to one computer object by `dNSHostName`,
then reads the computer DACL. A second CA on the same host requires an explicit
`ca` selector. The operator must already have WriteDACL or GenericAll over the
computer; the module never treats the CA name alone as evidence of control.

```sh
purplesploit validate discover \
  --domain example.test --dc-ip 198.51.100.10 \
  --as-cred operator@example.test --target ca.example.test \
  --output ./validation-run

purplesploit validate run ADCS-ESC5-CA-COMPUTER \
  --domain example.test --dc-ip 198.51.100.10 \
  --as-cred operator@example.test --target ca.example.test \
  --param 'trustee=candidate' \
  --output ./validation-run --yes
```

The run requires the new ACE in a DACL readback and, by default, verifies its
removal. `--retain-access` leaves only a positively observed grant and emits a
host-bound control capability. A later compatible action, such as a GenericAll
RBCD pivot, must verify its own prerequisites and prove its own result. A grant
to a different trustee requires that trustee's credential before it can be
used. A dirty rollback stops composition. The module does not change CA
configuration, certificate material, or RPC/DCOM permissions.

The [owned-lab review](reviews/ADCS-ESC5-CA-COMPUTER-LIVE-30NOV2026.md)
records default cleanup, retention, and a read-only `discover` result using
ordinary CLI commands. The lab fixture's temporary grants and accounts were
removed after independent ACL readback.

The [RBCD handoff review](reviews/ADCS-ESC5-CA-COMPUTER-RBCD-HANDOFF-LIVE-30NOV2026.md)
records a two-command retained ESC5 grant to GenericAll/RBCD and ticket-backed
SMB access. For that route, use `--as-cred` with the grantee's stored identity
on the second command and `--param pivot=rbcd`. If that identity cannot remove
its temporary computer, supply a same-domain rollback identity with
`--cleanup-as-cred`. When the operator host cannot resolve the CA DNS name,
`--dns-server` enables a target-IP-aware ticket access check. The second
command must report both terminal access and verified rollback.
