# ESC7 ManageCA operator command

When a scan finds ManageCA for the current identity, run one CLI technique to
assign its temporary certificate officer role, use a pending certificate,
and remove that role:

```sh
purplesploit-validate run ADCS-ESC7-OFFICER \
  --domain <domain> --dc-ip <dc-ip> --user <operator> \
  --target <ca-host> --param ca=<ca-name> --param template=<template> \
  --param impersonate=<target-principal> --param target_host=<proof-host> \
  --output <run-dir>
```

Supply the operator credential through the normal CLI credential option or
`--as-cred`. The command checks the CA ACL before and after assignment, and
requires verified role removal and local key cleanup before reporting success.
For unattended `run` execution, add `--yes --allow-destructive`. For
`autopwn --execute`, supply its normal scope fence. Once the receipt proves a new usable identity, the
private store and `autopwn --execute` can rescan under it.

If the account already has certificate officer rights, choose
`ADCS-ESC7-PENDING`. This route refuses to change or remove a pre-existing
officer assignment.

## Automatic route from an operator scan

When the CA has granted the current identity direct ManageCA and publishes a
`SubCA` template, the engine can bind this route without CA/template/target
parameters. Supply an explicit scope, a DC IP, and the current credential:

```sh
purplesploit-validate autopwn --execute --yes --allow-destructive \
  --domain <domain> --dc-ip <dc-ip> --user <operator> \
  --scope <dc-ip>,<ca-ip> --scope-domain <domain> \
  --bloodhound-rescan --output <run-dir>
```

The interactive risk prompt remains active; `--dangerous` is the explicit
unattended acceptance flag. `--prefer-technique ADCS-ESC7-OFFICER` orders this
route ahead of other eligible candidates without changing any eligibility or
scope check. If the CA publishes a different pending-request template, supply
`--param ADCS-ESC7-OFFICER.template=<template>`.

The DC can be given by IP. BloodHound collection reads the fenced DC's LDAP
banner to derive the hostname its collector requires. The derived hostname
must also fit the declared domain fence.
