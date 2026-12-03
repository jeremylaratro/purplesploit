# Aranum network and host enumeration

Use `aranum/network-enum` for the nmap-to-network-findings orchestration
interface, and `aranum/privesc-enum` for a single host's audited read-only
privilege-escalation checks over SSH/WinRM. Both are registry capabilities;
neither is an exploit receipt or a drop-in replacement for AD `discover`.

Start the unified operator surfaces:

```sh
purplesploit-tui
```

Inside the TUI:

```text
registry list aranum
registry explain aranum/network-enum
registry explain aranum/privesc-enum
registry run aranum/network-enum
registry run aranum/privesc-enum
```

Each `run` invocation prompts for the live bound inputs and credentials. Run
only the capability appropriate to the owned lab task. The default registry
loader requires `include_aranum=True`; the stock TUI opts in and the web
surface explicitly registers both providers. These loader keywords are not
shell flags.

**Current execution limits:** the stock TUI runtime supplies no
`command_runner`, so live privesc execution there returns `no_command_runner`.
The web background path supplies a subprocess runner for privesc. Neither
stock surface injects `Runtime.aranum_runner` for network-enum; that provider
therefore returns a reachability/reference result without running network
enumeration, as described below.

The CLI family `purplesploit-cli registry list`,
`purplesploit-cli registry explain <id>`, and
`purplesploit-cli registry run <id>` is not implemented in this checkout's
dispatcher/parser. `purplesploit-cli run` accepts validation techniques, not
aranum registry IDs. Use the implemented TUI/web lifecycle rather than assuming
registry execution flags exist on the CLI.

For live host enumeration in an isolated loopback lab:

```sh
purplesploit-web --host 127.0.0.1 --port 8000 --data-dir ./aranum-lab --insecure
```

This example disables authentication. In the web **Capability catalog**,
select the capability and credential, choose **Load / rebind parameters**,
review the bound form, then submit. Use authenticated deployment settings
for shared access. Read-only catalog/description requests are available at:

```sh
curl --fail --silent --show-error \
  'http://127.0.0.1:8000/api/v1/registry/capabilities?surface_kind=aranum'
curl --fail --silent --show-error --get \
  --data-urlencode 'id=aranum/privesc-enum' \
  http://127.0.0.1:8000/api/v1/registry/capability
```

## Network-enum: nmap input and findings by reference

Select `aranum/network-enum` and use form values such as:

```text
nmap_input: /absolute/path/owned-lab-scan.xml
domain: <domain>
dc_ip: <dc-ip>
username: <user>
output_dir: /absolute/path/private-lab-enum
```

`nmap_input` is required: supply an existing in-scope nmap output file suitable
for `aranum run -i`. It is not a CIDR field or an instruction to run nmap.
`domain`, `dc_ip`, `username`, secret `password`, and `output_dir` are optional.
There is no `nt_hash` parameter on this capability. Credentials can be prebound
from the selected credential, but no credential is statically required.
Without an output setting it uses `./aranum-enum`; unlike privesc, this
provider does not automatically bind `Runtime.output_dir`.

The prepared provider builds an `aranum run -i ... -o ...` invocation and
returns a reference under
`<output-root>/network-enum/<token>/findings.json`. It first verifies that the
vendored `auto-enum.sh` resource is available. Missing resources return
`inconclusive`, `ran: false`, `aranum_orchestrator_unavailable`.

With no injected `aranum_runner`, the result is **`status: running`,
`ran: false`**, `result_shape: findings_by_reference`, and a prospective
`findings_ref`. No aranum process is launched and no findings file is written
by this adapter. That status does not mean an active scan is progressing.

An application-provided runner receives the constructed argv. A normal return
sets `complete` / `ran: true`; a raised provider failure returns `error` /
`aranum_runner_error`. The adapter does not validate the runner's exit result,
run `aranum report` itself, check that the referenced file exists, or read its
contents. A configured real runner must fulfill the findings-file contract.
Check the artifact and its provenance before treating the reference as data.
The registry envelope exposes coded status/reference only; runner output and
the credential-bearing argv stay private. An externally produced findings
file is outside that envelope's redaction guarantee.

## Privesc-enum: one host over SSH or WinRM

For a Linux host, select `aranum/privesc-enum` and enter:

```text
target_host: <host>
privesc_os: linux
username: <user>
per_script_deadline: 45
overall_deadline: 300
max_bytes: 65536
```

Supply the password in its secret field. For Windows use `privesc_os=windows`,
`domain=<domain>`, and a password or NT hash. A hash takes precedence when both
are supplied. Domain is passed for WinRM, not SSH. Use password authentication
for ordinary SSH; accepting/forwarding the hash field does not establish SSH
support for NT-hash authentication. The account must already have remote
command access, and NetExec (`nxc`) must be installed locally.

`auto` is the default OS setting and resolves to **Linux/SSH**; it does not
detect Windows. Supply one authorized host, not a host range. A target can be
prebound from the invocation's host/IP context or entered as `target_host`.
There is no `dc_ip` parameter for this single-host capability.

The Linux transport uses `nxc ssh` with a base64-shipped bash wrapper; the
Windows transport uses `nxc winrm` and PowerShell. The Linux wrapper requires
utilities including `base64`, `timeout`, `head`, and `date`. Per-script limits
run on the remote host, with an overall remote deadline and a local NetExec
timeout of `overall_deadline + 30` seconds. The defaults and adapter bounds are:

| Parameter | Default | Bound / meaning |
| --- | --- | --- |
| `per_script_deadline` | 45 s | 1–600 s |
| `overall_deadline` | 300 s | 1–3,600 s |
| `max_bytes` | 65,536 | 1,024–1,048,576 per script |
| `output_dir` | Runtime output root, otherwise `./aranum-privesc` | Coded findings root |

The audited Linux subset is `sudo-enum.sh`, `suid-gtfobins.sh`,
`writable-files.sh`, `cron-enum.sh`, `capabilities-enum.sh`, and
`host-posture.sh`. It surveys sudo/SUID opportunities, writable paths,
scheduled execution, capabilities, and host posture.

The Windows subset is `Get-ADCSMisconfig.ps1`,
`Get-AlwaysInstallElevated.ps1`, `Get-ScheduledTasks.ps1`,
`Get-ServiceMisconfig.ps1`, `Get-TokenPrivileges.ps1`, `Get-NamedPipes.ps1`,
`Get-PetitPotamSignals.ps1`, and `Get-PrintNightmare.ps1`. These enumerate
configuration/signals; the signal names do not authorize exploitation.
`Invoke-PrivEscEnum.ps1` and `Get-UnquotedServices.ps1` are excluded because
they write probe files. The read-only contract applies to this pinned audited
subset, not every script in the vendor tree. Missing subset resources fail
closed as `aranum_standalones_unavailable`.

## Reading privesc output and respecting its safety boundary

The result reports `checks_run`, `checks_expected`, `vectors_found`,
`severity_counts`, `partial`, `truncated`, OS/target, and `findings_ref`.
The file at `<output-root>/privesc-enum/<token>/findings.json`
(`aranum.privesc.v1`) contains those coverage fields plus `vectors`. Each
vector has only `vector_id`, an allowlisted `script`, a fixed coded `section`,
and `severity` (`info`, `warn`, `critical`). Unknown section headers collapse
to `unknown`; raw target text is not used as a public section name.

Remote records are nonce-framed so NetExec banners/authentication lines are
not mistaken for findings. Raw decoded records, stdout/stderr, and possible
secrets remain in private products. A marker indicates a candidate condition,
not confirmed exploitable access. Zero vectors is meaningful only alongside
coverage/status.

`complete` requires a completion marker, records from every expected script,
no truncation or nonzero recorded script return codes, and no local timeout.
Partial runs retain parsed vectors but return `incomplete`, with codes such
as `no_completion_marker`, `timeout`, `truncated`, or `script_error`.
Missing NetExec returns `inconclusive` / `missing_dependency:nxc`; absent
runner/host, transport errors, and unavailable vendor resources also cannot
report a complete audit. A findings write failure leaves the counts intact
and `findings_ref: null`.

Privesc-enum is `read_only: true` and `mutating: false`, but **`destructive:
true`** because it executes remote scripts. The broker requires explicit
destructive confirmation; web background jobs also ask for per-run approval.
Applicable authorization/policy denial prevents execution. It performs no
escalation or target configuration writes, but authentication, remote process
activity, and host/tool logs remain observable. NetExec receives passwords or
hashes on its local child-process argv; public redaction does not remove that
local exposure. This adapter does not provide the secrets scanner's isolated
temporary `NXC_PATH` logging lifecycle.

## Relationship to discover and the existing aranum pipeline

`purplesploit-cli discover` probes AD technique viability from credentials
and scope. It does not automatically call either new registry capability,
consume their findings references, or run host privesc checks. Discovery alone
is read-only; its separate `--exploit` option enables eligible validation
execution and is not needed for enumeration.

```sh
purplesploit-cli discover --domain '<domain>' --dc-ip '<dc-ip>' \
  --user '<user>' --password '<password>' --scope '<host-scope>' \
  --output ./owned-lab-discover
```

For the existing aranum enumeration/validation pipeline, `--nmap` feeds
`aranum run -i`, followed by `aranum report`; `--findings-json` reuses an
existing aranum network findings artifact and skips enumeration. These are
pipeline inputs, not parameters of privesc-enum, and setting them on
`discover` does not make it dispatch network-enum. The pipeline can continue
into validation; review its execution/confirmation behavior separately.
The coded privesc/fleet `findings.json` formats are not aranum network finding
input for that pipeline.

Use [fleet privesc](FLEET-PRIVESC-OPERATOR.md) for bounded multi-host auditing
with a ranked cross-host summary, and [SECRETS-SCAN](SECRETS-SCAN-OPERATOR.md)
when the task is bounded file/secret discovery rather than configuration
enumeration.
