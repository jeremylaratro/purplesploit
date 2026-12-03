# Unified secrets scan

Use `validation/SECRETS-SCAN` to look for exposed secret material under an
authorized directory or in downloaded SMB loot. The display name is
`SECRETS-SCAN`; registry commands use the full ID. Every transport feeds the
same `loot_rules` detector: `local_path` for a local/mounted tree, `ssh` for a
Linux host, `winrm` for a Windows host, and optional `manspider` for SMB
acquisition. Findings are review signals, not proof that a credential works.

## Enablement and registry surfaces

This provider is opt-in: the application must build its broker registry with
`include_secrets_scan=True` or explicitly register `SecretsScanProvider`.
`include_secrets_scan` is a `build_registry` keyword, **not a CLI flag**.
The stock TUI and web composition roots in this checkout do not enable it.
Installing an optional transport does not register the provider. Confirm that
`validation/SECRETS-SCAN` appears in your deployment's catalog before running.

For an application deployment that has opted in, start its unified web service
on loopback for an owned lab:

```sh
purplesploit-web --host 127.0.0.1 --port 8000 --data-dir ./secrets-lab --insecure
```

The unmodified command will serve its stock catalog without SECRETS-SCAN;
provider registration is an application integration prerequisite. `--insecure`
disables authentication and is appropriate only for the isolated loopback lab
example. Inspect the configured deployment's catalog/description with:

```sh
curl --fail --silent --show-error \
  http://127.0.0.1:8000/api/v1/registry/capabilities
curl --fail --silent --show-error --get \
  --data-urlencode 'id=validation/SECRETS-SCAN' \
  http://127.0.0.1:8000/api/v1/registry/capability
```

In the web **Capability catalog**, select the provider, set engagement domain
`<domain>` and controller `<dc-ip>`, select a credential, and choose
**Load / rebind parameters**. Even a local scan needs those context fields
through the current web validation-ID surface; they do not turn a local scan
into a DC connection. Review the bound inputs, authorize destructive execution,
and approve the browser job's per-run gate. The browser submits background
jobs, which supply the command runner needed for SSH/WinRM.

For example, this API request submits a local scan without a credential to
the already enabled loopback deployment. Replace the context and root with
your owned-lab values:

```sh
curl --fail --silent --show-error \
  -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:8000/api/v1/registry/run <<'JSON'
{
  "id": "validation/SECRETS-SCAN",
  "config": {"domain": "<domain>", "dc_ip": "<dc-ip>"},
  "inputs": {
    "transport": "local_path",
    "root": "/mnt/owned-lab-share",
    "max_depth": 4,
    "max_files": 100,
    "deadline_s": 60
  },
  "background": true,
  "confirm_destructive": true
}
JSON
```

Approve the pending job gate in the web UI and inspect its final public
result there or at `GET /api/v1/registry/jobs/<job-id>`. For remote variants,
add a `credential` object such as `{"selector":"<user>@<domain>"}` referencing
the service's credential store, and change the transport/host/root inputs as
below. `POST /api/v1/registry/prepare` with the ID and context returns the bound
form without executing. Include `engagement_id` / `approval_id` when required
by your configured policy.

The TUI uses the same lifecycle after its registry has opted in:

```sh
purplesploit-tui
```

```text
registry list technique
registry explain validation/SECRETS-SCAN
registry run validation/SECRETS-SCAN
```

`run` prompts for context and the live bound schema, including hidden secret
fields. The stock TUI runtime has no command runner: enabling the provider
alone supports local reading, but SSH/WinRM also need an injected runner or
the web background path. TUI `explain` requires legacy technique metadata
absent from this provider, so it cannot explain SECRETS-SCAN. The prepared
`run` form or web prepare response is the authoritative parameter list.

The unified CLI enables SECRETS-SCAN in its shared registry:
`purplesploit-cli registry list --category loot` and
`purplesploit-cli registry explain validation/SECRETS-SCAN` expose the catalog
and bound schema. Execute with `purplesploit-cli registry run
validation/SECRETS-SCAN --domain example.test --dc-ip DC_IP --allow-destructive
--param transport=local_path --param root=/owned/evidence`. Use repeatable
`--param KEY=VALUE` or `--prompt` for bound inputs, and `--as-cred SELECTOR`
with `--output`, `--cred-store-dir`, or `--cred-store-file` for stored credentials.
`--password` without a value prompts with hidden input. Runs use the shared
ExecutionBroker gates and print only its public result.

## Built-in transport recipes

These are bound form inputs, not shell flags. Keep optional Target / scope
blank when supplying `target_host` in the form, or use the same host in both.
Each remote invocation accepts one IP literal or DNS name: CIDRs, ranges, and
comma/space host lists are refused. Drive separate runs for multiple hosts.

For an already mounted owned share or local evidence directory:

```text
transport: local_path
root: /mnt/owned-lab-share
max_depth: 4
max_files: 100
deadline_s: 60
```

No scanner credential or remote host is needed for `local_path`; select no
credential. Mounting/authentication is an operator prerequisite. Reads use
the local process's permissions. The descriptor-anchored reader pins the
starting mount and refuses symlink/path escapes; it does not mount shares.

For a bounded Linux directory read over NetExec SSH:

```text
transport: ssh
target_host: <host>
root: /srv/owned-app/config
username: <user>
max_depth: 3
max_files: 100
deadline_s: 90
```

Supply `password` in its secret field. `root` must be an absolute POSIX path
without `..`, control characters, or the rejected shell/find metacharacters.
Spaces are supported. The remote reader needs bash and its GNU-style utility
support (`find`, `timeout`, `stat`, `dd`, `readlink`, `base64`, and procfs).
It stays on the starting filesystem, rejects symlinks, checks the opened file's
location, and bounds traversal and file operations remotely.

For an owned Windows directory over NetExec WinRM:

```text
transport: winrm
target_host: <host>
root: C:\OwnedLab\Config
username: <user>
domain: <domain>
max_depth: 3
max_files: 100
deadline_s: 90
```

Supply secret `password` or `nt_hash`; a hash takes precedence. The account
needs WinRM command access. Use a Windows drive path, not a UNC share path.
The bounded PowerShell reader uses the shared rule pack's filename prefilter.
`nxc` must be installed on the operator host for both remote readers.
Although the SSH adapter also accepts/forwards `nt_hash`, ordinary SSH
password access should use `password`; target support is not implied.
`domain` is used for WinRM/MANSPIDER, not passed to the SSH command.

For `transport=manspider`, supply one `target_host`, `username`, and password
or hash, with optional `domain` and `dc_ip`. No `root` is required; it scans
the acquired private loot tree. See [MANSPIDER](MANSPIDER-OPERATOR.md) for its
installation, acquisition limits, and coverage caveats.

## Bounds and detector coverage

All transports use these common scan settings; integer values clamp to at
least 1 and the ceiling shown. MANSPIDER additionally has `threads`, default
4, clamped to 1–16. Its acquisition and later loot scan have different coverage
limits, detailed in its guide.

| Parameter | Default | Ceiling |
| --- | --- | --- |
| `max_depth` | 8 | 64 |
| `max_entries` | 20,000 | 200,000 |
| `max_files` | 500 fetched candidates | 5,000 |
| `max_file_bytes` | 1,000,000 bytes | 10,000,000 |
| `max_total_bytes` | 20,000,000 bytes | 200,000,000 |
| `deadline_s` | 60 s | 1,800 s |

Filename rules choose candidate content and also produce presence findings.
Content is not read from every arbitrary file. A suggestive filename is a
signal even when its contents are unavailable or contain no secret.

| Rule family | Examples of coded categories |
| --- | --- |
| Key material and containers | `ssh_private_key`, `putty_private_key`, `private_key_file`, `private_key_block`, `keepass_db`, `pkcs12_bundle` |
| Windows and application configuration | `windows_unattend`, `dotnet_config`, `dotenv`, `gpp_groups`, `gpp_cpassword`, `service_config_creds`, `db_connection_string`, `password_assignment` |
| Developer, cloud, and service files | `cloud_or_vcs_creds`, `netrc_creds`, `npm_token`, `docker_registry_creds`, `kube_config`, `terraform_state_or_vars`, `htpasswd_hash`, `suggestive_name` |
| Content tokens and embedded credentials | `aws_access_key_id`, `aws_secret_access_key`, `api_token`, `jwt_token`, `github_token`, `gitlab_token`, `slack_token`, `slack_webhook_url`, `stripe_api_key`, `azure_storage_account_key`, `basic_auth_in_url` |

The dedicated KeePass and PKCS#12 filename rules are presence-only; the scanner
does not decrypt those containers. A name matching another fetch rule can
still cause its bytes to be read within the scan bounds.
Obvious binary formats are not fetched for content scanning. The scanner does
not promise arbitrary document extraction or universal secret detection. A
regex work budget can skip adversarially expensive content while preserving
filename signals and marking coverage incomplete.

## Output, private values, and failure handling

The public result contains coded status/transport, `findings`, `by_category`,
up to 200 opaque `loc:` IDs in `hits`, `files_scanned`, `files_fetched`,
`bytes_fetched`, and `content_skipped`. Normal scan results also include
`entries`, `partial`, and `unscanned`. Built-in remote results can identify the
operator-supplied `target_host`. A single file can match multiple categories;
`findings` is not a count of unique credentials, and `files_scanned` includes
filename-only checks.

Matched values, raw file paths, context, and the `loc:`-to-path mapping stay in
private `JobResult` products (`detail.locations` and `detail.reveals`). Normal
CLI/TUI/web renderers serialize the public envelope only. There is no public
secret export or registry-owned `findings.json` writer in this adapter.
Do not expect the public `loc:` ID to reveal a path or be stable across runs.
Hits are not automatically authenticated or promoted into chainable credentials.

Missing roots are rejected before execution. An invalid remote host/root,
missing auth/tool/runner, isolation failure, unreachable transport, unreadable
root, or unusable SSH rule prefilter yields a coded non-success result.
Examples include `invalid_root`, `invalid_target_host`,
`missing_dependency:nxc`, `no_command_runner`, `root_unreadable`, and
`ssh_unreachable` / `winrm_unreachable`. An authorization denial stops execution.

Traversal failures, depth/entry/time limits, oversized/unreadable candidates,
exhausted fetch budgets, dropped remote records, or skipped expensive content
make the scan `incomplete`. A bounded, fully scanned tree can be `complete`
with zero findings; an unreachable or unscanned tree cannot be reported clean.
Inspect coverage fields as well as findings before accepting a negative result.

The provider is read-only and non-mutating but statically marked
`destructive: true` for its remote execution variants. The broker therefore
requires destructive confirmation **even for `local_path`** and enforces
applicable authorization/policy gates. These readers do not write target files,
but remote execution and authentication can create host audit activity.

SSH/WinRM file records contain reversible base64, not encryption. Each run
uses an isolated private `NXC_PATH`, removed afterward, to keep those records
out of the operator's persistent NetExec profile; failure to establish isolation
prevents dispatch. Passwords/hashes still reach NetExec's local process argv.
Public redaction does not protect against local process inspection or target
logging. MANSPIDER has a separate, persistent private-artifact lifecycle.
