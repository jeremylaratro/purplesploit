# On-host file search and credential handoff

## Operator route

`purplesploit validate run HOST-FILE-SEARCH --domain <d> --dc-ip <dc> --target <host> --user <u> --password <p> --param root=<Windows directory>`.
The target host and search root are explicit. WinRM PowerShell execution is the
transport; the operator's account must be allowed to use it. The same executor
must remain available to `discover`, `chain`, and fenced `autopwn` when its
preconditions and live recipe are verified.

## Bounded recipe

1. Walk the selected directory read-only using a streaming file-system enumerator.
   Bound elapsed time, entries, depth, eligible files, per-file bytes, and total
   returned bytes. Skip reparse points. Record a partial outcome for every bound
   or denied subtree; never claim full coverage on truncation.
2. Return file bytes over a nonce-tagged, base64-encoded private channel. Match
   content with the existing SHARE-LOOT rules; put raw paths and values only in
   private memory or the opt-in terminal reveal, never in receipts or audit.
3. Parse only named GPP and explicit-realm dotenv account/password pairs into
   candidate credentials. Reauthenticate each candidate over SMB before making
   it a usable typed credential. A plain `password=` line has no identity and
   cannot create a pivot.
4. The proof receipt reports bounded counts, partial state, and login outcome.
   No runtime host, domain, principal, path, or secret is tied to GOAD.

## Gates

- Unit tests: path/secret redaction, bounded traversal, no false credential from
  location-only text, failed login cannot pivot, successful login yields a typed
  credential, CLI dispatch and argument validation.
- Live owned-lab check: remote read through the installed operator command,
  then a temporary named-credential fixture with a verified SMB login and
  independently confirmed fixture deletion. Mark the recipe verified only after
  that full path succeeds.
- CI across supported Python versions and quality checks; merge after green.
