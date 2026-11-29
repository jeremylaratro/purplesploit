# On-host file search operator command

Use this when the selected account has WinRM access to a Windows host and a
specific local directory is in scope. It reads bounded text, XML, INI, config,
and dotenv files. It uses the existing loot rules to find potential secrets.
Only a named account/password pair that authenticates over SMB becomes a
chainable credential.

```sh
purplesploit validate run HOST-FILE-SEARCH \
  --domain lab.example --dc-ip dc.lab.example \
  --target member.lab.example --user operator --password '<private>' \
  --param 'root=C:\Users\Public' --param max_depth=2 \
  --param max_files=32 --allow-destructive
```

WinRM PowerShell execution is
classified as destructive for the operator gate even though the recipe reads
files. Direct `run` prompts for acceptance; noninteractive use requires both
`--yes` and `--allow-destructive`.

For a fenced recursive run, provide the same root as a technique selector:

```sh
purplesploit validate autopwn --domain lab.example --dc-ip dc.lab.example \
  --user operator --password '<private>' --scope member.lab.example,dc.lab.example \
  --param 'HOST-FILE-SEARCH.root=C:\Users\Public' \
  --execute --yes --allow-destructive
```

Autopwn requires its normal typed risk acceptance unless `--dangerous` is set.
The host must be in the explicit fence. A found `password=` value without an
account name remains a private reveal, never a pivot.
