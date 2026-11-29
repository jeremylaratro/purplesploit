# Orange Cyberdefense item ledger — 29 Nov 2026

The pinned 2025.03 taxonomy contains 707 nested items under 128 subjects in 17
attack categories. This revision adds a deterministic, package-local item index
and a strict claim file. Run `python -m purplesploit.capabilities.ocd --items`
to inspect every row. The source digest is
`08873e1f4392ca860f9cca9ce5a69ee432dd8ab0a0e1163f303d68cc23e9d3a2`.

Current item status: **19 explicitly implemented, 5 partial, 683 unmapped**.
The first claims bind exact map commands to existing code: DNS zone transfer,
AS-REP roasting, ESC1 certificate request, NetExec Pass the Hash, and DCSync.
These are audited examples of the claim contract, not a claim that the entire
subject or all alternative commands are implemented. The subject audit is now
4 complete, 46 partial, 78 unmapped; a subject status does not silently fill
its item rows.

An item may be a command spelling, a concept, or a distinct technique. Several
commands are alternate tools for one technique. Item claims must name a real
executor or module; the ledger separately exposes whether a mapped executor's
recipe is verified. The package rejects stale IDs, missing module references,
and duplicate claims. The build script regenerates the index from the pinned
taxonomy and its test compares every row and source hash.

Next executable slices should classify the remaining items into distinct
techniques and command alternatives, then implement the missing modules.
The `low_access / Search files` item is now **partial**: the independent
HOST-FILE-SEARCH executor reads text/XML/INI/config/dotenv files through
operator-selected WinRM scope and can hand off a named account after SMB login.
It does not parse compressed DOCX content or claim every alternative invocation
of the map's `findstr` command. SHARE-LOOT remains the separate SMB/NFS crawl.
TimeRoasting was unmapped in the baseline; its upstream `timeroast.py`
tool was not provisioned as an operator command. A temporary copy of the script
was run in the Kali test container against the owned lab with RIDs 1000–1100,
rate 30/s, and a five-second no-response limit. It returned one NTP hash for
RID 1001. The hash is kept in a mode-600 research artifact and is not in the
repository or this record. This proves bounded hash acquisition, not cracking,
account mapping, authentication, or a chainable credential. Neither gap should
be papered over by mapping SHARE-LOOT or a raw hash to unrelated rows.

Follow-up: a bounded, operator-dispatchable TimeRoast executor now maps the
item and subject as **partial**. Its acquisition path passed a live lab check;
the full crack-and-login recipe remains unverified. See
`docs/reviews/TIMEROAST-LIVE-NEGATIVE-CONTROL-29NOV2026.md`.

A second reviewed claim pass maps existing, independently registered recipes
for Kerberoasting, RBCD, S4U2self, SAM/LSA/gMSA reads, Shadow Credentials,
and ticket forging. The item rows are exact; broad subject coverage was not
inferred. Three rows remain partial despite a verified executor: the NTDS
item's unconstrained `secretsdump` invocation differs from the executor's
`-just-dc` path; Golden Certificate forging does not expose the map's
`-subject` argument; Diamond Ticket accepts one signing-key form per run
rather than the map's combined flags. See
`docs/reviews/OCD-EXISTING-RECIPE-CLAIMS-29NOV2026.md`.

The CA signing-key backup is now an independent, operator-dispatchable
`CA-KEY-BACKUP` executor. The exact `adcs/4/3` and `persistence/6/0` backup
command rows are implemented. It preflights Certipy's fixed remote artifacts,
verifies the key-bearing PFX, and independently checks remote cleanup. A live
operator CLI chain handed its private PFX capability to `GOLDEN-CERT`, which
authenticated through a forged certificate. See
`docs/reviews/CA-KEY-BACKUP-LIVE-29NOV2026.md`. The remaining ESC14 and other
ADCS rows are still unmapped.
