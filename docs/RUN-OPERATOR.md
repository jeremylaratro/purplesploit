# Run from the operator CLI

Use `run` to validate one known technique against its primary object, or
accept a reviewed discovery proposal. Choose the technique, inspect its
inputs, execute the validation, and read the proof verdict and steps in its
receipt.

## When to use this (vs. the other commands)

- Use `run` to prove one known technique.
- Use `discover` for read-only reconnaissance to choose techniques.
- Use `autopwn` to plan or execute a multi-hop path.
- Use `chain` to bind known targets.
- Use `pipeline` for the legacy aranum-then-validate workflow.

Reach for `run` when you know the technique and target, or have reviewed a
proposal from `discover --proposals`.

## Inputs

Invoke `purplesploit-validate run`; the equivalent entry point is
`purplesploit-cli validate run`.

- Supply `TECHNIQUE`, `--domain corp.local`, and `--dc-ip 10.0.0.10`.
- For authenticated recipes, use `--user alice` with `--password`, `--hash`,
  or `--aes-key`; `--hash` accepts `LM:NT` or `:NT`.
- Alternatively, use `--as-cred` with a stored principal,
  `principal@domain`, or zero-based store index.
- `--kdc-host` defaults to `--dc-ip`. Use `--dns-server` for Kerberos
  target-host resolution.
- `--output` selects the engagement artifact directory; default:
  `./validation-run`.

`--target` maps to the technique's primary object. Its meaning depends on
the technique: `KERBEROAST` maps it to `principal`, while `SHARE-LOOT` maps
it to `hosts`, a comma-separated host list.

Use `run TECHNIQUE --explain` to list every accepted `--param KEY=VALUE`
key, target meaning, and operator guidance without running the technique.
Repeat `--param` for multiple keys; omit the technique prefix used by
discover selectors. Required targets and parameters depend on the technique.
Explain defaults are illustrative; actual defaults may depend on the
finding, credential, and selected variant.

Use `--proposal ID` to accept a stored proposal after fresh prerequisite
checks. It requires `--as-cred` and conflicts with `--target` and `--param`.
Copy the printed proposal command, including its output directory.

## Workflow

1. Run `run --list` to choose a technique by family and purpose.
2. Run `run TECHNIQUE --explain` to inspect its target, parameters, and
   static recipe properties. Listing needs no connection or credentials;
   explaining needs no authentication.
3. Supply the connection, credential, and technique inputs, or copy a
   reviewed proposal command.
4. Execute the command and respond to any acceptance prompt.
5. Read the proof verdict and steps; inspect the receipt under
   `<output>/receipts/`.

## Worked examples

Inspect the catalog and the inputs for `KERBEROAST`:

```sh
purplesploit-validate run --list
purplesploit-validate run KERBEROAST --explain
```

Validate `KERBEROAST` for `svc_sql` with a stored credential:

```sh
purplesploit-validate run KERBEROAST --domain corp.local --dc-ip 10.0.0.10 \
  --as-cred alice@corp.local --output ./run --target svc_sql \
  --param wordlist=/usr/share/wordlists/rockyou.txt \
  --param reauth_target=10.0.0.10
```

Here `--target` supplies `principal`. The wordlist supports offline cracking;
`reauth_target` selects the host for proving the recovered credential.
The proof is a successful login as that principal.

Inventory shares and search bounded content on a selected host:

```sh
purplesploit-validate run SHARE-LOOT --domain corp.local --dc-ip 10.0.0.10 \
  --user alice --password '<password>' --output ./run \
  --target 10.0.0.20
```

For `SHARE-LOOT`, `hosts` is optional and defaults to the finding host plus
configured extra targets. Inspect its explanation before changing inputs.

## Output & proof

Read the proof verdict and steps. Receipts are stored under
`<output>/receipts/`; `--json` prints the full receipt.

A terminal gets a readable summary; piped output defaults to JSON.
Force either format with `--human` or `--json`. Proof receipts are
secret-free.

The catalog describes static recipe metadata. Variants and live
prerequisites may differ; use the receipt to assess the actual validation.
Use `creds list --output ./run` to inspect stored credential entries.

## Safety

Run only against the authorized owned-lab objects. Review both `mutating`
and `destructive` recipe properties before execution; a non-destructive
recipe can still modify an object.

Destructive non-interactive execution requires
`--allow-destructive --yes`. Interactive runs always prompt for acceptance;
`--allow-destructive` has no effect there. Each destructive operation still
prints a warning. Nothing is a silent bypass.

`--yes` accepts recommended defaults only for implemented, verified recipes.
`--timeout` defaults to 300 seconds per tool. Use
`run TECHNIQUE --help-all` to inspect advanced options.
