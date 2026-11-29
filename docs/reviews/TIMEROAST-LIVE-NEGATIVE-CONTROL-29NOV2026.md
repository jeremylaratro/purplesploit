# TimeRoast bounded live validation — 29 Nov 2026

The owned lab's DC returned one Hashcat 31300 MS-SNTP hash for RID 1001. A
BloodHound computer record maps that RID to `MEEREEN$` in `essos.local`. The
first acquisition used the upstream Timeroast script with an explicit
1000–1100 range, rate 30/s, and five-second no-response limit. The package's
new single-RID collector then returned one correctly formatted hash for RID
1001 against the same DC. It used one NTP query and a five-second deadline.

The shipped validation CLI parser, loaded from this worktree in the Kali test
container, dispatched `run TIMEROAST` with that RID and account, and a
two-entry control wordlist. Its public receipt recorded `roast: true`,
`crack: false`, `complete: false`; no SMB login was attempted. This is an
expected negative control, not proof that the computer account has a weak
password. The public CLI output omitted the NTP hash and both control words.
The receipt, private hash file, pot file, and wordlist were mode 600.
After moving hash and pot files into a unique private run directory, the same
CLI negative control was repeated with `roast: true`, `crack: false`, and no
secret markers in its public JSON. The new hash and pot files remained mode
600 inside an owner-only directory.

An offline Hashcat 31300 run against the lab's `rockyou.txt` wordlist exited
without a candidate (`--show` returned zero lines). This is a bounded negative
for that wordlist only; it does not prove the computer password uncrackable.
The read-only upstream collector was also bounded to RIDs 1000–1500 at 80
queries/s and a ten-second no-response limit. It returned four hashes. A
Hashcat 31300 run against the same wordlist returned zero candidates for all
four. The hash and pot files remain private; this result does not establish a
crackable credential or a completed TimeRoast exploitation recipe.

Private evidence is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/timeroast-slice-20261129/`.
No hash, candidate password, or pot content is committed. The recipe is
deliberately unverified for automatic execution. Full proof still requires a
successful crack, an independently verified RID-to-account binding, and an
authenticated login using the cracked password.
