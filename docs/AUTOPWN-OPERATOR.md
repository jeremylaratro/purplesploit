# Autopwn from the operator CLI

Use `autopwn` to plan — and, when explicitly authorized, execute — an adaptive,
fenced multi-hop capability path toward a goal. It probes current conditions,
chooses an eligible hop, verifies the hop's receipt and rollback, rescans under
any credential it gains, and repeats until the goal is reached or the run is
bounded out. The default is a read-only dry plan; execution is gated behind an
explicit scope fence and a typed risk acceptance.

## When to use this (vs. the other commands)

- Use `autopwn` for **adaptive multi-hop** validation: you want the engine to
  discover and chain hops, rescanning after each identity gain.
- Use `run` to prove **one** known technique against its primary object.
- Use `discover` for **read-only** recon to choose techniques (it never executes
  hops or changes identity).
- Use `chain` to bind a **fixed** set of known targets into a path you specify.
- Use `pipeline` for the legacy aranum-then-validate workflow.

Reach for `autopwn` when you have a starting credential and an authorized scope
and want a goal-directed path rather than a single proof.

## Inputs

Invoke `purplesploit-validate autopwn`; the equivalent entry point is
`purplesploit-cli validate autopwn`.

- **Connection / credentials:** `--domain`, `--dc-ip` (plus `--kdc-host`,
  `--dns-server` as needed); authenticate with `--user` + `--password`/`--hash`/
  `--aes-key`, or `--as-cred <principal@domain|index>` from the private store. A
  run may start without a user if in-scope share content yields a usable
  credential.
- **Scope fence (required for execution):** `--scope HOST,...` (repeatable) and/or
  `--scope-domain DOMAIN,...`; `--scope-enumerate DOMAIN` materializes computer
  hosts via an explicitly fenced DC. The fence applies to every dispatched
  destination. No lab hosts, accounts, or credentials are built in.
- **Goal:** `--goal` (default `S_DA`). Valid values include `S0_user_creds`,
  `S_DA`, `S_acl_control`, `S_ca_signing_key`, `S_domain_hashes`,
  `S_rbcd_write`, `da_creds`, `dc_tgt`, `krbtgt`, and `cert:HOST,...` among
  others (`autopwn --help` lists the full set).
- **Bounds:** `--max-hops` and `--max-time` bound the run.
- **BloodHound:** fresh DC-only path data is collected per authenticated identity
  by default; `--no-bloodhound-rescan` disables it when the collector is
  unavailable, and `--bloodhound-zip <archive>` uses an operator-owned snapshot.
- **Public selectors:** `--param TECHNIQUE.KEY=VALUE` (repeatable; public
  selectors only, no secrets or private paths); see `run TECHNIQUE --explain`.

## Workflow

1. **Dry plan** (read-only) with the low-privilege account you already have:

   ```sh
   purplesploit-validate autopwn --domain <domain> --dc-ip <dc-ip> \
     --user <user> --password <password> \
     --scope <dc-ip>,<ca-host>,<share-host> --scope-domain <domain> \
     --output <run-dir>
   ```

2. Review the planned path and the hops it proposes.
3. **Execute** the discovered path with the same engagement settings plus the
   execution gate (see Safety):

   ```sh
   purplesploit-validate autopwn --domain <domain> --dc-ip <dc-ip> \
     --user <user> --password <password> \
     --scope <dc-ip>,<ca-host>,<share-host> --scope-domain <domain> \
     --output <run-dir> --execute --yes --allow-destructive
   ```

4. Read the report: each attempted hop, its receipt, and whether the goal was
   reached. Use `creds list --output <run-dir>` to inspect any recovered or
   retained credentials for later use.

## Worked examples

Inspect retained PFX/ticket material by metadata without exposing its value, then
start a follow-up execution from a stored credential:

```sh
purplesploit-validate creds list --output <run-dir>
purplesploit-validate creds export <store-index> --output <run-dir> \
  --file <new-private-path.pfx>
purplesploit-validate autopwn --execute --yes --allow-destructive \
  --domain <domain> --dc-ip <dc-ip> --scope <dc-ip>,<ca-host> \
  --output <run-dir> --as-cred <store-index>
```

Search an in-scope NFS export instead of SMB during the run:

```sh
purplesploit-validate autopwn --execute --yes --allow-destructive \
  --domain <domain> --dc-ip <dc-ip> --scope <share-host> --scope-domain <domain> \
  --output <run-dir> --share-protocol nfs
```

Use the same `--output` (or the same `--cred-store-dir`) on each invocation so the
private store is shared across hops.

## Output & proof

The report lists each attempted hop and whether the goal was reached, with a
proof receipt and rollback status per hop. A terminal gets a readable summary;
piped output defaults to JSON (force with `--human` / `--json`). Proof receipts
are secret-free.

- **Access lifecycle.** Successful mutating hops clean up by default. Add
  `--retain-access` to keep proved access for later use; the report records
  `access_lifecycle: retain` and marks retained hops `rollback: retained` — it
  never labels intentional retention as verified cleanup. A failed or interrupted
  hop still attempts cleanup. Retention adapters cover ADCS ESC1, ESC2, ESC3,
  ESC5, ESC6, ESC10, ESC13, ESC14, and ESC15, plus ADD-MEMBER group membership;
  other mutating techniques are skipped before their first write in retain mode
  and emit `retention_unsupported`.
- **Ephemeral credentials.** `--proof-only` lets the run use gained credentials
  and SHARE-LOOT findings during that invocation but keeps their private stores
  in a temporary directory removed when execution ends (including on
  interruption); an existing store stays intact, and a selected `--as-cred` entry
  is copied into the temporary store for the run. `--proof-only` conflicts with
  `--retain-access`. `--no-collect-creds` prevents credential collection for a
  single technique where no handoff is needed.
- **Retained material details.** Retained PFX and Kerberos tickets are saved in
  the private store and inspectable by metadata; `creds export` writes a new
  `0600` file and refuses an existing path. ESC10 retains a Schannel-proved PFX
  after restoring the account UPN (available for manual certificate auth; not
  selected by `--as-cred`, which accepts password, hash, AES key, and Kerberos
  cache credentials). For ADD-MEMBER, a positive `memberOf` readback is required
  before membership is retained; a retained membership is a directory change, not
  a new `creds list` entry.

## Safety

- **Execution is gated.** `--execute` auto-executes mutating AD techniques and
  requires **all** of `--yes`, `--allow-destructive`, and a scope fence, **plus** a
  typed risk acceptance. Add `--dangerous` only for an unattended run that has
  already accepted that warning. Without these, autopwn produces a dry plan.
- **Each destructive operation still prints a loud warning** — nothing is a silent
  bypass.
- **Kerberos targets by name.** For an IP target the operator host must resolve it
  to a DNS name so the SMB Kerberos service ticket uses the host name; otherwise
  the reader fails closed.
- **Scope only owned assets.** The host/domain fence applies to each dispatched
  destination; stay within the authorized owned-lab scope.

See `run TECHNIQUE --explain` for per-technique inputs, and the integration guides
(`FLEET-PRIVESC`, `SECRETS-SCAN`, `MANSPIDER`, `ARANUM-ENUM`) for the backends a
path may use.
