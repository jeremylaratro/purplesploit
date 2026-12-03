# Registry from the operator CLI

Use `purplesploit-cli registry` to discover and execute the **shared capability
registry** — the single catalog of capabilities (aranum enumeration,
fleet-privesc, secrets-scan, and the module-framework commands) that the CLI,
TUI, and web surfaces all drive through one execution broker. It is how the new
integrations become runnable from the command line at parity with the other
surfaces.

## When to use this (vs. the validate commands)

- Use `registry` to run a **capability** — a fleet-privesc audit, a secrets scan,
  an aranum enumeration, or a framework module — through the shared broker.
- Use `purplesploit-cli validate …` (`discover`/`run`/`autopwn`/…) for the IOC25
  **technique-validation** engine.
- The registry is the surface-agnostic layer: the same capability IDs and schemas
  appear identically in the TUI (`purplesploit-tui`) and web (`purplesploit-web`).

## Subcommands

```
purplesploit-cli registry list      # catalog grouped by surface and category
purplesploit-cli registry explain <id>   # metadata, bound schema, operator guide
purplesploit-cli registry run <id> ...    # execute through the broker; public JSON only
```

- **`list`** prints every capability grouped by surface (`aranum`, `module`) and
  category (`enumeration`, `local_privesc`, `ad`, `crack`, …), with each
  capability's ID, name, and execution mode (`sync` or `background`).
- **`explain <id>`** prints the capability's metadata as JSON: category,
  `surface_kind`, `execution_mode`, description, `cred_requirements`,
  `coarse_params`, and a `metadata` block (read-only / mutating / destructive
  flags, transport, and any script subsets). Use it to learn what a capability
  needs before running it.
- **`run <id> …`** prepares and submits the capability through the shared broker
  and returns a **public JSON job result** — secrets are held out of band, never
  echoed in the result.

## Workflow

1. `registry list` to find the capability ID you want (e.g.
   `aranum/fleet-privesc`, `aranum/privesc-enum`).
2. `registry explain <id>` to see its credential requirements, parameters, and
   whether it is read-only / mutating / destructive.
3. `registry run <id>` with the required credentials/params; read the returned
   public JSON job result.

## Worked examples

```sh
# browse the catalog
purplesploit-cli registry list

# inspect a capability's requirements and safety flags
purplesploit-cli registry explain aranum/privesc-enum

# execute a capability through the shared broker
purplesploit-cli registry run aranum/fleet-privesc --help
```

## Output & proof

`list` and `explain` are read-only and print to the terminal (explain emits
JSON). `run` returns a **public** job result: the broker keeps credentials and
other private inputs in an out-of-band store and never includes them in the
returned JSON. Destructive or mutating capabilities are gated by the broker's
fail-closed confirmation/authorization checks.

## Safety

The registry runs through the same ExecutionBroker as every other surface:
destructive operations require explicit confirmation, and the engagement policy
(when enabled) authorizes targets fail-closed. Capabilities marked
`destructive: true` in `explain` change remote state — review the metadata before
running. Scope every run to authorized owned-lab assets.

See the backend guides for capability specifics: `FLEET-PRIVESC-OPERATOR.md`,
`SECRETS-SCAN-OPERATOR.md`, `ARANUM-ENUM-OPERATOR.md`, `MANSPIDER-OPERATOR.md`.
