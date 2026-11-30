# GPO-ABUSE linked-client proof and cleanup

The owned lab's one-member policy supplied a bounded GPO fixture. The fixture
temporarily granted the operator a direct ACE, ran the ordinary `GPO-ABUSE`
executor against the policy, refreshed the linked computer, and removed the ACE
in a `finally` block. The executor placed a harmless SYSTEM task in SYSVOL.
Its receipt observed the marker on the linked computer, then verified removal
of the client task and marker, deletion of the new SYSVOL task and directories,
restoration of the extension list, and matching forward-bumped LDAP/GPT
versions. It produced no reusable chain credential or access capability.

An independent read-only scorer checked 13 conditions after the run. It found
both versions at 23, the original extension list restored, the task XML and
new directories absent, the client marker and scheduled task absent, and the
fixture ACE absent. The public receipt had `complete=true`, terminal proof
`ok=true`, rollback `verified=true`, and `dirty=false`. The score is `passed`.
The receipt SHA-256 is
`23c2b6f5b1e66fee61be6d4ac06094594a74ba0426239dd46745ebfe8832b07b`.

The ordinary `purplesploit-validate run GPO-ABUSE` path was then exercised as
a separate subprocess using `--as-cred 0`, `--yes`, `--allow-destructive`, and
operator-supplied target and linked-host parameters. It exited 0 and wrote a
`complete=true` receipt. Its independent read-only score passed all 15 checks:
the same GPO and client cleanup checks above, plus CLI exit success and removal
of the private fixture credential store. Both versions were 25 after the CLI
rollback. The CLI receipt SHA-256 is
`5edb3a5f24ba0e9bea6fd11e792be6c63bc651ad3db4e053340939780f6d3989`.

Reproducible research artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/gpo-live-20261130/`:
`driver.py`, `driver_inner.py`, `cli_inner.py`, `task_xml_check.py`,
`score_inner.py`, `receipt.json`, `status.json`, `score.json`,
`cli-run/receipts/GPO-ABUSE.json`, `status-cli.json`, and `score-cli.json`.
The password is read from the
lab configuration by the host driver, piped into Kali over stdin, and omitted
from public artifacts. No policy GUID, host, or account from this fixture is in
product runtime.

The live diagnosis found four protocol issues: Impacket needs `-target-dn` for
a GPO DN; NXC defaults to `C$` unless SYSVOL is selected explicitly; Group
Policy stops parsing CSE GUIDs when the list is out of order; and an immediate
task needs a valid Task Scheduler XML definition and trigger. Earlier attempts
stopped before mutation or returned incomplete with verified rollback. One
on-demand client task left by the prior recipe was removed and independently
verified absent before this final run. The executor now checks that client task
during rollback.

This proves the recipe and ordinary CLI path on one linked host with a reachable
WinRM cleanup path. The full IOC25 matrix remains open. GPO-ABUSE is a terminal
proof technique; it creates no typed
product to hand to another technique after cleanup.

Protocol references: [MS-GPOL sorted GPO extension list](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/b0e5c9e8-e858-4a7a-a94a-4a3d0a9d87a2),
[MS-GPPREF Scheduled Tasks CSE assignment](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/a00e597a-cd21-4a97-9277-f53fae251acf),
[Microsoft Azure GPO immediate task example](https://github.com/Azure/ArcEnabledServersGroupPolicy/blob/main/ArcGPO/%7B1BAEEB14-8CB1-42FC-960B-55C4B45AFB0B%7D/DomainSysvol/GPO/Machine/Preferences/ScheduledTasks/ScheduledTasks.xml).
