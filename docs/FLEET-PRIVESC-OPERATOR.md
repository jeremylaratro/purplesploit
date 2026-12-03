# Fleet privilege-escalation audit

Use `aranum/fleet-privesc` to run the read-only `aranum/privesc-enum` subset
across an owned host scope, including fleets of 100+ hosts. It uses a bounded
worker pool, contains individual host failures, and groups repeated signals
into ranked vector classes. It enumerates possible escalation conditions; it
does not exploit them or prove privileged access.

Start the unified web service for an owned, local lab:

```sh
purplesploit-web --host 127.0.0.1 --port 8000 --data-dir ./fleet-lab --insecure
```

In the web **Capability catalog**, select `aranum/fleet-privesc`, supply an
authorized credential, and choose **Load / rebind parameters**. Enter
`<host-scope>` in the bound `scope` field, select the OS, review the budgets,
and authorize destructive execution. The background job asks for per-run
approval before dispatch. The example server has no authentication and is
bound to loopback; use your deployment's authentication for shared access.

For example, use these form values for an owned Windows member-server scope:

```text
scope: @/absolute/path/owned-windows-hosts.txt
privesc_os: windows
username: <user>
domain: <domain>
concurrency: 8
per_host_deadline: 180
wall_budget: 1800
host_budget: 256
top_n: 25
drilldown_hosts: 20
```

Supply the password or NT hash through the secret field or credential selector.
Use `linux` for SSH. Split mixed Windows/Linux fleets into separate runs: one
OS selection and one credential are applied to every host. `auto` means
Linux/SSH, not OS detection. There is no fleet `dc_ip` parameter; put `<dc-ip>`
in the scope only if that controller is explicitly authorized for this audit.

## Registry availability and invocation

The loader exposes this provider only with `include_fleet=True` (default
`False`). This is a `build_registry` keyword, not a command-line flag. The
stock TUI opts in, and the web service explicitly registers the provider on
its shared broker registry.

```sh
purplesploit-tui
```

Inside the TUI:

```text
registry list aranum
registry explain aranum/fleet-privesc
registry run aranum/fleet-privesc
```

`run` prompts for the bound parameters and hides secret input. In this
checkout the stock TUI does not inject a `Runtime.command_runner`, so live
per-host audits there return `no_command_runner` outcomes. Use the web
background path for live transport execution; it supplies the subprocess
runner. Listing or explaining a provider does not establish transport readiness.

The unified CLI enables fleet and aranum capabilities automatically:
`purplesploit-cli registry list --surface aranum`,
`purplesploit-cli registry explain aranum/fleet-privesc`, and
`purplesploit-cli registry run aranum/fleet-privesc --allow-destructive
--as-cred SELECTOR --param scope=192.0.2.10,192.0.2.11` use the shared registry
and ExecutionBroker gates. Select the engagement credential store with `--output`,
`--cred-store-dir`, or `--cred-store-file`; supply other bound inputs with
repeatable `--param KEY=VALUE` or `--prompt`. The CLI supplies the subprocess
runner for live audits, waits for completion, and prints only the public result.

The web registry also exposes read-only catalog and description requests
(against the loopback lab server above):

```sh
curl --fail --silent --show-error \
  'http://127.0.0.1:8000/api/v1/registry/capabilities?surface_kind=aranum'
curl --fail --silent --show-error --get \
  --data-urlencode 'id=aranum/fleet-privesc' \
  http://127.0.0.1:8000/api/v1/registry/capability
```

To submit the same Windows audit through the web registry API, select an
existing credential in the web service's shared credential store. Replace the
scope and selector placeholders before running in a second terminal:

```sh
curl --fail --silent --show-error \
  -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:8000/api/v1/registry/run <<'JSON'
{
  "id": "aranum/fleet-privesc",
  "credential": {"selector": "<user>@<domain>"},
  "inputs": {
    "scope": "<host-scope>",
    "privesc_os": "windows",
    "concurrency": 8,
    "per_host_deadline": 180,
    "wall_budget": 1800,
    "host_budget": 256
  },
  "background": true,
  "confirm_destructive": true
}
JSON
```

The response is a job snapshot, not the finished audit. Review and approve its
pending gate in the web UI. `GET /api/v1/registry/jobs/<job-id>` returns the
snapshot and final public result. The API also supports
`POST /api/v1/registry/prepare` with the same ID/context to inspect the bound
form before submitting. Add `engagement_id` and `approval_id` to the request
when your enforced policy requires them.

## Scope, credentials, and limits

`scope` accepts a CIDR, a comma/whitespace-separated host list, or an
`@/path/to/hosts.txt` file. Hosts files accept commas, whitespace, newlines,
and `#` comments. A VLAN must be supplied as a CIDR or explicit hosts; VLAN
names/numbers are not resolved. Expansion preserves first-seen order and
removes duplicate host strings. CIDRs expand to host addresses, including the
special `/31` and `/32` cases. The expansion ceiling is 65,536 hosts;
`host_budget` does not make an oversized input scope valid.

The invocation's Target / scope and the bound `scope` parameter are **merged**.
Do not leave an unrelated target selected when submitting an inline scope.
Empty or invalid scopes return coded `inconclusive` results, including
`empty_scope`, `invalid_scope`, and `scope_too_large`.

The credential fields are `username`, secret `password` or `nt_hash`, and
optional `domain`. They can be prebound from the selected credential or entered
in the form. A hash takes precedence over a password; domain is forwarded for
Windows/WinRM. Use a password for ordinary Linux SSH access; accepting a hash
field does not make the target SSH service support NT-hash authentication.
NetExec (`nxc`) must be installed on the operator host, and the account must
have remote command access on each audited host.

| Parameter | Default | Accepted bound / meaning |
| --- | --- | --- |
| `concurrency` | 16 | 1–256 simultaneous host audits |
| `per_host_deadline` | 120 s | 1–3,600 s per-host wall guard |
| `wall_budget` | 1,800 s | 1–86,400 s fleet wall budget |
| `host_budget` | 1,024 | 0–65,536 attempted hosts, in scope order |
| `top_n` | 25 | 0–500 classes in the public `signal`; 0 shows none |
| `drilldown_hosts` | 20 | 0–500 host names per public class and capped inconclusive list |
| `per_script_deadline` | 45 s | Per-host remote script limit, capped at 600 s |
| `overall_deadline` | 300 s | Per-host remote wrapper limit, capped at 3,600 s |
| `max_bytes` | 65,536 | Per-script output cap; 1,024–1,048,576 |
| `output_dir` | Runtime output root, otherwise `./aranum-fleet` | Registry-owned findings root |

The fleet tightens each host's `overall_deadline` to at most
`max(1, floor(effective_host_deadline) - 30)` seconds to accommodate NetExec's
30-second subprocess slack, and tightens `per_script_deadline` to that overall
limit. The effective host deadline also considers the remaining wall budget.
Small wall/deadline settings can leave partial results; these are bounded
execution controls, not a guarantee of complete coverage within that time.

An unlaunched host beyond a host or wall budget is coded `budget_exhausted`;
an overrun can become `per_host_timeout`. One unreachable or failing host does
not abort its neighbors. `host_budget=0` attempts no hosts.

## Reading the result

Start with `scope_size`, `hosts_submitted`, `hosts_audited`, `hosts_affected`,
`hosts_inconclusive`, `status_counts`, `halted`, and `budget`. An audited host
can have a **partial** (`incomplete`) result; `hosts_audited` is not a count of
fully completed hosts. `hosts_affected` means at least one coded vector, not
confirmed exploitability. `complete` requires every host result to be complete
and the run not to have halted. Otherwise the aggregate is `incomplete`, with
`partial_fleet` or `budget_halted`.

`signal` groups vectors by `(os, script, section, severity)`. Repeated hits on
one host increase `occurrences` but count that host once in
`affected_host_count`. Ranking is descending severity (`critical`, `warn`,
`info`), then script-based exploitability tier (`direct`, `chain`, `recon`),
then affected-host count, then occurrences. A critical class outranks any
volume of informational hits. These tiers prioritize review; they are not
exploitation receipts. `severity_counts` counts vector occurrences.

Each signal row carries `rank`, `class_id`, `script`, coded `section`, severity,
tier, display `score`, counts, a capped `affected_hosts` list, and
`affected_hosts_overflow`. Inspect `signal_truncated` and
`inconclusive_hosts_overflow` before treating the visible rows as exhaustive.

Follow `findings_ref` to
`<output-root>/fleet-privesc/<token>/findings.json`. This
`aranum.fleet-privesc.v1` document contains **all ranked classes**, every
affected host for each class, and the full coded inconclusive-host list,
regardless of `top_n` or `drilldown_hosts`. It is a full coded drilldown, not
raw per-host stdout. A write failure leaves `findings_ref: null` while retaining
public counts and the compact signal.

## Safety posture

The fleet reuses the audited [single-host subset](ARANUM-ENUM-OPERATOR.md)
without adding exploit steps or target configuration writes. It still runs
remote code over SSH/WinRM, generates authentication/process activity, and is
marked `read_only: true`, `mutating: false`, **`destructive: true`**. The broker
requires explicit destructive confirmation and applies configured policy gates.
Do not infer an automatic host fence from enumeration intent; submit only the
approved scope.

The aggregate consumes coded vectors only. Raw script output and per-host
secret-bearing evidence remain in private runtime products; the public report
includes operator-supplied host identifiers but no raw evidence. NetExec passes
passwords/hashes on its local child-process command line. That local exposure
and tool/host logging are outside the public-report redaction boundary.
