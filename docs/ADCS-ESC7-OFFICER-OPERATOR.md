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
