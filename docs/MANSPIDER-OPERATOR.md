# MANSPIDER SMB content acquisition

Use the optional `manspider` transport of `validation/SECRETS-SCAN` when an
owned SMB server's content should be downloaded and checked without first
mounting its shares. It is a backend of the unified scanner, not a separate
registry capability. MANSPIDER acquires candidate files; purplesploit's own
shared `loot_rules` detector scans the downloaded tree and produces the coded
findings.

Install the optional extra in the same environment that runs purplesploit:

```sh
pip install 'purplesploit[manspider]'
```

The extra installs the `man-spider` distribution, which provides the
`manspider` executable. MANSPIDER is AGPL-licensed and optional. Purplesploit
does not import its package code: it invokes an argv-list subprocess at arm's
length through the command runner. Installation alone does not enable the
SECRETS-SCAN provider or establish remote access.

## Enable and invoke through the registry

As of v8.2.0 the shared `build_full_registry()` factory enables the
secrets-scan provider, so `validation/SECRETS-SCAN` is exposed **on every
supported surface by default** — the CLI, TUI, and web all build through that
factory over the one broker. (A custom composition root can still pass
`include_secrets_scan=True` to `build_registry(...)` explicitly, but no opt-in
is needed on the stock surfaces.)

On a deployment that has enabled the provider, launch the unified web service
for an isolated loopback lab:

```sh
purplesploit-web --host 127.0.0.1 --port 8000 --data-dir ./manspider-lab --insecure
```

This example disables authentication; use your deployment's authenticated
configuration for shared access. In **Capability catalog**, select
`validation/SECRETS-SCAN`, set engagement context `<domain>` / `<dc-ip>`, select
an authorized credential, and load the bound form. Submit these inputs:

```text
transport: manspider
target_host: <host>
username: <user>
domain: <domain>
dc_ip: <dc-ip>
threads: 4
max_depth: 4
max_file_bytes: 1000000
max_entries: 20000
max_files: 100
max_total_bytes: 20000000
deadline_s: 120
```

Supply the password or NT hash in the secret field/credential selector, not
in a public target string. `root` is unnecessary and does not select a remote
SMB directory: the backend always scans its own fresh loot tree. A registry
runtime output directory is required; the web service supplies it. The host
must be one IP literal or DNS name, not a range, CIDR, or list. Use only a
server whose shares are authorized for acquisition; this adapter has no
operator-facing share allowlist parameter.

`username` plus `password` or `nt_hash` is required. A hash takes precedence;
`domain` and `dc_ip` are optional transport inputs. When supplied, `dc_ip`
must be an IP literal, not a DNS hostname. The web surface separately requires
nonempty domain/DC engagement context for validation IDs.

Authorize destructive execution and approve the browser job's per-run gate.
The scanner is read-only/non-mutating, but its capability has the same static
destructive gate for every transport. It can download sensitive material and
generate SMB authentication/read activity; it does not exploit a found secret.

The TUI route, once its registry has opted in, is:

```sh
purplesploit-tui
```

```text
registry list technique
registry run validation/SECRETS-SCAN
```

Choose `manspider` in the prompted form. Unlike the SSH/WinRM readers, this
backend falls back to `SubprocessRunner` if no command runner is injected.

The CLI registry family dispatches this provider too (v8.2.0+):

```sh
purplesploit-cli registry explain validation/SECRETS-SCAN
purplesploit-cli registry run validation/SECRETS-SCAN \
  --param transport=manspider --param target_host=<host> \
  --domain <domain> --dc-ip <dc-ip> --as-cred <principal@domain> --output ./run
```

The capability inputs (`transport`, `target_host`, …) are bound parameters passed
with repeatable `--param KEY=VALUE`; credentials come from `--as-cred` (or
`--user`/`--password`), never a public parameter string.

Use `registry explain` (CLI or the web prepare response / TUI bound run form)
for schema discovery. The *validation* `run <TECHNIQUE> --explain` path still
cannot describe SECRETS-SCAN — it requires legacy per-technique metadata this
provider does not carry — so use the registry `explain`/bound form instead.
See [SECRETS-SCAN](SECRETS-SCAN-OPERATOR.md) for the full surface caveats.

## Acquisition limits and detection

The subprocess receives one host, credentials, optional domain/controller,
and a filename regex built from the shared detector's fetch and presence
rules. Downloads stay enabled. `threads` defaults to 4 and clamps to 1–16.
The adapter forwards `max_file_bytes` as MANSPIDER's size limit, `max_depth`
as its depth limit, and `deadline_s` as the subprocess timeout.

After acquisition, the existing contained local-path scanner applies all
common [scan bounds](SECRETS-SCAN-OPERATOR.md), using the remaining deadline
(with a minimum local scan allowance of one second). In particular,
`max_entries`, `max_files`, and `max_total_bytes` limit the **loot scan**;
they are not forwarded as aggregate download or disk quotas to MANSPIDER.
The remote acquisition can download more files/bytes than the detector scans.
Budget private disk space accordingly.

The detector finds the same filename/config/key/token categories as the
built-in transports. MANSPIDER console output and logs are not parsed as
findings, and an exit code of zero alone does not prove success. Filename-only
signals do not prove usable secrets, and binary container presence does not
mean the container was decrypted.

## Results and private artifact handling

The public result contains `transport: manspider`, coded status/error,
category/count summaries, opaque `loc:` hits, and an independent opaque
`loot:` reference when private directories were allocated. It never exposes
the downloaded path, command/log text, auth values, or target host through
this backend's result projection. A `loot:` reference is not a filesystem path
or public download URL.

MANSPIDER logs its credential-bearing command under its home directory. The
adapter therefore creates a fresh private `0700` run directory beneath
`Runtime.output_dir`, with separate `home` and `loot` children; that run
directory is also the subprocess working directory. Tool logs are outside the
tree fed to the detector. Isolation creation failure is fail-closed: there is
no fallback to the operator's normal HOME or an operator-submitted root.

Private products record `home_dir`, `loot_dir`, and the scanner's
`detail.locations` / `detail.reveals`. These directories **persist** for private
operator handling, including failure cases; public-result rendering or release
does not delete them. Protect and remove the entire private run directory under
your engagement's retention policy, including logs as well as downloaded
files. Password/hash arguments can also be visible in the local subprocess
command line while MANSPIDER runs.

If the executable is absent, the result is `inconclusive` with
`manspider_unavailable`, not an import error or a clean scan. Missing/invalid
credentials, an invalid target/controller, isolation errors, and scan errors
also stop with coded non-success results. With no scannable loot, the result
is `inconclusive` (`manspider_no_loot`, or the applicable timeout/failure code).
If loot exists, timeout or subprocess failure preserves its findings but
returns `incomplete` with `manspider_timeout` or `manspider_failed`.

`complete` means the acquired loot tree was scanned within the configured
bounds after a non-failing, non-timeout subprocess. It does **not** establish
that every SMB share was reachable or every remote file was acquired. Empty
loot is not evidence of a secret-free server.
