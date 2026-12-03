# Discover from the operator CLI

Use `discover` to identify viable validation techniques from one credential
and an authorized scope. Discovery is read-only by default. Review its
viability results, save proposals, then choose a command to run. Discovery
alone does not execute hops or change identity.

## When to use this (vs. the other commands)

- Use `discover` for reconnaissance to choose techniques.
- Use `run` to prove one known technique against its primary object.
- Use `autopwn` to plan or execute a multi-hop path.
- Use `chain` to bind known targets.
- Use `pipeline` for the legacy aranum-then-validate workflow.

Reach for `discover` when you have a credential and scope but have not
chosen the validation to perform.

## Inputs

Invoke `purplesploit-validate discover`; the equivalent entry point is
`purplesploit-cli validate discover`.

- Supply `--domain corp.local` and `--dc-ip 10.0.0.10`.
- For authenticated recipes, use `--user alice` with `--password`, `--hash`,
  or `--aes-key`; `--hash` accepts `LM:NT` or `:NT`.
- Alternatively, use `--as-cred` with a stored principal,
  `principal@domain`, or zero-based store index.
- `--kdc-host` defaults to `--dc-ip`. Use `--dns-server` for Kerberos
  target-host resolution.
- Repeat `--target` to add host scope.
- Repeat `--param TECHNIQUE.KEY=VALUE` to bind public selectors.
  Discover selectors must not contain secrets or private paths.
  Use `run TECHNIQUE --explain` to inspect accepted keys and target meaning.
- `--output` selects the engagement artifact directory; default:
  `./validation-run`. Proposal examples below use a private `./run` directory.

Use `--proposals` to save reviewable commands for viable, verified
candidates. It requires `--as-cred` and a private output directory, and
conflicts with `--exploit`.

For scoped BloodHound ACL targets, add `--scope-domain` matching `--domain`.
It requires `--proposals`. Choose either `--bloodhound-zip` for an
operator-supplied archive or `--bloodhound-rescan` for fresh DC-only
ACL/group collection. Both require that matching domain fence; they conflict.

Use `--aranum` for native IOC25 probes plus full recursive aranum enumeration:
`auto-enum.sh` followed by `iterative-enum.sh`. Supply `--nmap FILE` or
`--findings-json FILE`; discovery never starts nmap. Reused findings need
their sibling `inventory.json` and auto-enum tree for the recursive pass.
Failures are coded `INCONCLUSIVE`.

## Workflow

1. Select an existing stored credential and prepare a private output directory.
2. Run `discover --proposals` with the domain, DC, and credential selector.
3. Read the viability table and review the printed proposal commands.
4. Copy a printed proposal command and run it. Acceptance performs fresh
   prerequisite checks.
5. Read the run receipt; use `creds list --output ./run` to inspect stored
   credential entries.

## Worked examples

Create proposals using an existing stored credential:

```sh
purplesploit-validate discover --domain corp.local --dc-ip 10.0.0.10 \
  --as-cred alice@corp.local --output ./run --proposals \
  --scope-domain corp.local
```

Include an operator-supplied BloodHound archive in the reviewed scan:

```sh
purplesploit-validate discover --domain corp.local --dc-ip 10.0.0.10 \
  --as-cred alice@corp.local --output ./run --proposals \
  --scope-domain corp.local --bloodhound-zip ./bloodhound.zip
```

Add recursive aranum enumeration from an existing nmap file:

```sh
purplesploit-validate discover --domain corp.local --dc-ip 10.0.0.10 \
  --user alice --password '<password>' --output ./run \
  --aranum --nmap ./scan.xml --param SHARE-LOOT.hosts=10.0.0.20
```

## Output & proof

Read the viability table as `OK` = viable, `?` = unknown, `X` = not viable.
With `--proposals`, human output prints each proposal's ID, technique, host,
and copyable command. Aranum findings merge into a separate section.

A terminal gets a readable summary; piped output defaults to JSON.
Force either format with `--human` or `--json`. Full receipts are available
in JSON. Proof receipts are secret-free; viability identifies a candidate
for validation.

## Safety

Stay within the authorized owned-lab scope. Discovery alone is read-only.
`--exploit` executes eligible verified, viable, complete techniques and
requires non-mutating techniques unless `--allow-destructive` is supplied.

Review mutating and destructive operations separately: they are distinct
recipe properties. Destructive non-interactive execution requires
`--allow-destructive --yes`. Interactive runs always prompt for acceptance;
`--allow-destructive` has no effect there. Each destructive operation still
prints a warning. Nothing is a silent bypass.

`--yes` accepts recommended defaults only for implemented, verified recipes.
`--timeout` defaults to 300 seconds per tool; aranum applies it per process.
Use `--help-all` to inspect advanced options.
