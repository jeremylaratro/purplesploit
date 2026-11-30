# Bounded password spray operator command

`PASSWORD-SPRAY` takes exactly one candidate password and at most 25 account
names. Create owner-only input files, then use an output directory dedicated to
the engagement. The output directory contains an owner-only attempt ledger;
each account is tried at most once there across rescans and interrupted runs.

```sh
chmod 600 /private/users.txt /private/candidate.txt
purplesploit validate run PASSWORD-SPRAY \
  --domain lab.example --dc-ip dc.lab.example --target dc.lab.example \
  --spray-users-file /private/users.txt \
  --spray-password-file /private/candidate.txt \
  --output /private/engagement-run --allow-destructive
```

The account file has one bare account name per line; the password file has one
line. The command refuses symlinks, non-private files, duplicate accounts, and
more than 25 accounts. It stops on an observed lockout and waits two seconds
between unsuccessful attempts. A success marker is followed by fresh SMB
authentication in a separate NetExec profile. Only that second login yields a
typed password credential for the credential store and next scan. The public
receipt contains no candidate value or private file path.

The recipe has a live owned-lab CLI proof with an independent SMB login. Its
`verified_recipe=True` status permits automatic hopping only when the operator
supplies both private files and explicitly allows the destructive gate.
