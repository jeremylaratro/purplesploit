# TimeRoast operator command

`purplesploit validate run TIMEROAST` requests the MS-SNTP hash for one account
RID. The operator supplies the DC, the RID, and the account name derived from
an independent SID-to-account observation such as BloodHound. The tool never
scans an unbounded RID range. It then tries an explicitly chosen offline
wordlist and reauthenticates over SMB. Only a successful login completes the
recipe and yields a reusable named credential.

```sh
purplesploit validate run TIMEROAST \
  --domain lab.example --dc-ip dc.lab.example --target dc.lab.example \
  --param rid=1001 --param 'principal=COMPUTER$' \
  --param wordlist=/path/to/wordlist --output /private/run
```

The exact RID and account must match the engagement. A raw NTP hash is shown
only through the opt-in `--show-flag` terminal sink and cannot become an
authentication credential. Private hash and Hashcat pot files are created
with mode 600; public receipts contain step outcomes, never the hash or
password. A failed crack or login leaves the receipt incomplete.

The installed `purplesploit-validate run TIMEROAST` command is equivalent.

The recipe remains `verified_recipe=False` and is excluded from autonomous
execution until a live crack, RID mapping, and reauthentication are proved.
The operator can run it directly; the generic credential handoff and rescan
contract is exercised by unit tests.
