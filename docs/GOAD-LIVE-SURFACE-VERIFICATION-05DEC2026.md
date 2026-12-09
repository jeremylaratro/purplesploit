# GOAD live surface verification — 05 December 2026

## Scope and safety boundary

This pass exercised the supported `purplesploit-web`, `purplesploit-cli`, and
`purplesploit-tui` entry points against the local GOAD network
`192.168.56.0/24`. The live hosts were:

| Host | Address | Observed role surface |
| --- | --- | --- |
| DC01 | `192.168.56.10` | AD DS, DNS, SMB, LDAP, HTTP, RDP |
| DC02 | `192.168.56.11` | AD DS, DNS, SMB, LDAP, RDP |
| DC03 | `192.168.56.12` | AD DS, DNS, SMB, LDAP, RDP |
| SRV02 | `192.168.56.22` | SMB, MSSQL, HTTP, RDP |
| SRV03 | `192.168.56.23` | SMB, MSSQL, HTTP, RDP |

The corporate `192.168.118.0/24` network and Tailscale were explicitly outside
scope and were not targeted. The first pass limited real execution to read-only
enumeration, parsing, share crawling, report generation, and harmless records.
For the authorized 6 December continuation, all five GOAD VMs were protected by
the `purplesploit-pre-full-matrix-20261206` snapshot before mutating and
credential-access recipes were exercised.

Isolated Docker NFS and WordPress/MariaDB fixtures supplied services absent from
GOAD. They were seeded only with harmless test data, remained confined to local
Docker networks, and were removed after verification.

## Live results

| Surface / feature | Result | Evidence |
| --- | --- | --- |
| GOAD reachability | Pass | Five hosts reachable; 49 TCP services imported |
| Shared inventory | Pass | Web, CLI, TUI, and legacy API saw the same 5 targets and 49 services |
| Registry catalog parity | Pass | 489 identical capabilities: 3 Aranum, 65 validation, and 421 normalized module operations |
| Registry schema preparation | Pass after fix | All 489 prepare successfully and every capability has a nonempty bound form |
| CLI Nmap parser | Pass | 5 hosts, 49 services, 54 observations |
| TUI Nmap parser | Pass | Same XML and database; no duplicate targets |
| Web Nmap import | Pass | Upload reported 5 imported hosts and retained the shared counts |
| Web capability execution | Pass | Foreground and background Nmap parser runs completed with 54 observations |
| Browser terminal execution | Pass | `use`, `show options`, `set`, and `run` completed through the shared broker |
| Authenticated GOAD discovery | Pass | 64 validation techniques evaluated; 16 definitely viable, 12 not viable, 36 unknown, and 8 reviewed proposals emitted |
| SMB SHARE-LOOT | Pass, partial coverage | 5 shares enumerated on DC02; 36 files and 7 directories inventoried; expected denied/admin and bounded-subtree outcomes remained explicit |
| NFS SHARE-LOOT | Pass | NFSv3 export discovered programmatically; 2 files and 2 directories inventoried with complete coverage |
| NFS unprivileged failure | Pass | Returned `privilege_required` instead of hanging or mislabeling the host unreachable |
| SECRETS-SCAN web parity | Pass after fix | Local-path scan ran without artificial AD scope; 2 files scanned, 0 findings |
| Destructive gates | Pass | All 44 statically mutating/destructive capabilities returned `destructive_unconfirmed` before execution |
| Target analysis | Pass | DC02 showed 12 detected services and 0 exploit findings |
| Assessments and findings | Pass | Five-host assessment and an informational verification finding created |
| Reports | Pass | JSON, Markdown, HTML, PDF, and XLSX generated and independently validated by file signature/parser |
| Responsive UI | Pass after fix | Desktop and 390x844 mobile navigation verified; drawer closes on navigation |
| Browser console | Pass | Zero warning/error messages after the final walkthrough |

## Defects found and corrected

1. **Registry CLI database split.** Registry module runs ignored
   `PURPLESPLOIT_DATA_DIR` and silently opened the default home database. The CLI
   composition now selects `<data-dir>/framework.db`, matching the web service.

2. **Brokered artifacts escaped their run directory.** Module adapters did not
   propagate `Runtime.output_dir` into `ExecutionRequest.run_dir`, so relative
   artifacts could land in the repository and web runs could target absent
   directories. The adapter now creates a private run directory and passes it to
   every module execution.

3. **Web could not prepare 65 validation capabilities without already knowing
   their scope.** The console therefore displayed `Parameters: []`, hiding the
   real form. Prepare now uses an illustrative, read-only context; execution still
   strictly requires a live domain and DC where the capability needs them. The
   measured prepare result moved from 53/118 to 118/118.

4. **SECRETS-SCAN was routed through the AD-only runtime in the web API and TUI.**
   Its local-path transport was unusable without fake domain/DC values. Web and
   TUI now route the registry-native provider directly, matching the CLI.

5. **Validation configuration was fragmented.** The broker API accepted only a
   small hand-picked subset of `ValidationConfig`, excluding SHARE-LOOT transport
   and bound controls. It now shares the dedicated validation API's allowlist and
   strict type/value checks while keeping output and credential-store paths
   server-owned.

6. **TUI registry naming mismatch.** `registry list validation` was rejected even
   though every ID uses the `validation/` prefix. CLI and TUI now accept
   `validation` as an alias for the canonical `technique` surface.

7. **Capability posture was visually false.** The dashboard labeled every legacy
   module “read-only” when its metadata actually says the posture is unknown.
   Unknown module posture is now shown explicitly as a warning.

8. **Capability jobs lost their name.** Registry background snapshots call the
   capability field `technique`; the Jobs view only checked `capability_id`, so it
   rendered an opaque job ID. It now displays the capability name.

9. **Navigation retained stale scroll position.** Moving from a long catalog to
   Overview could leave the primary heading clipped beneath the fixed header.
   View changes now reset the document scroll position.

10. **Overview ignored registry jobs.** The main job metric and recent-job panel
    only counted application-service jobs, while the Capability and Jobs pages
    used the registry job store. Overview now combines both canonical stores and
    uses the same capability labels as the Jobs page.

## Remaining deltas

- Provider-dependent operations still need their real operator material: Shodan
  needs an API key, AI automation needs a configured provider/model, and Ligolo/C2
  deployment needs compatible agent/beacon binaries plus a listener and route.
- WMI execution reached the working Impacket implementation on every surface but
  GOAD returned `WBEM_E_ACCESS_DENIED`; PSExec reached service creation but the
  target rejected cleanup. NetExec/WinRM execution on the same lab remained
  successful, so these are recorded as target/tool behavior rather than registry
  parity failures.
- ESC8 started the listener and coercion steps but the lab issued no certificate;
  its receipt correctly remained incomplete and reported rollback unverified.
- Workflow templates and integrations are visible in the unified console but are
  read-only there; their canonical APIs support more lifecycle operations than the
  current dashboard exposes.
- The dedicated validation page lists the 64 executor-backed techniques, while
  registry-native SECRETS-SCAN is the 65th validation capability in the shared
  catalog. The distinction is functional but should be stated more prominently.

## Authorized continuation — 06 December 2026

The second pass installed and verified the optional local toolchain (Nuclei,
WPScan, Wfuzz, ProjectDiscovery HTTPx, Shodan library, and a self-contained
Hashcat CPU/OpenCL runtime) and executed one real operation from every one of the
49 module families through the web broker. The initial sweep produced 35
successes and 156 observations; after removing harness contamination and fixing
the defects below, Hashcat and the read-only Impacket operations also passed.
Expected prerequisite or target results remained explicit rather than being
reported as product success.

All 64 executor-backed validation techniques were discovery-probed against GOAD:
16 were definitively viable, 12 definitively not viable, and 36 unknown because
their required target selector was absent. Eight reviewed proposals were emitted.
DCSYNC, DPAPI-BACKUP-KEY, LSA-DUMP, NTDS-DUMP, SAM-DUMP, SHARE-LOOT, and
SIGNING-RELAY completed with terminal proof. SHARE-LOOT completed within its
documented crawl budget and recorded `partial:deadline` and
`partial:subtree_denied`; ESC8 remained incomplete because no certificate was
issued.

Cross-surface live checks covered Hashcat, Aranum NFS, HTTPx, WPScan, Feroxbuster,
SQLMap, LDAP, Kerberoast, and WMIExec on web, CLI, and TUI. WMIExec returned the
same GOAD policy denial on all three. TUI `--defaults` is now genuinely
noninteractive for offline modules as well as target-bound modules.

Additional defects corrected in this continuation:

1. operation lookup used the legacy operation list, making advertised synthetic
   `#run` capabilities fail with `operation_not_found`;
2. current Aranum no longer accepts the legacy `--only` invocation without
   `aranum run -i`; the adapter now creates and imports the required Nmap bundle;
3. PSExec emitted a removed `-share` flag;
4. WMIExec preferred a broken distribution shim, then placed options after a
   remainder-consuming positional argument;
5. GetST omitted Impacket's required `-self` flag for its documented SPN-less
   S4U2self mode;
6. module adapters discarded the shared runtime timeout, allowing module tools to
   outlive web/CLI/TUI timeout settings;
7. validation `--json` mixed an informational credential banner into stdout;
8. reviewed proposals used a name selector that became ambiguous after NTDS-DUMP
   appended hash/AES credentials for the same principal; proposals now bind the
   stable credential-store slot;
9. the Terminal view focused its input by scrolling the document beneath the
   sticky header; navigation and reload now preserve the workspace origin.

## Regression coverage added

- shared CLI data-directory selection;
- module runtime-directory propagation;
- illustrative prepare with strict run scope;
- web SECRETS-SCAN without AD scope;
- validation config parity and rejection of invalid values;
- CLI/TUI `validation` surface alias;
- TUI SECRETS-SCAN runtime routing;
- console schema loading, job labels, posture warning, and scroll reset.

The focused execution/workflow/NetExec/web-adapter regression gate passed 100
tests. The final repository-wide gate passed 8,411 tests with 1 expected skip
and 0 failures in 541.42 seconds. A final live probe confirmed all 489 web
capabilities prepared with nonempty forms, the CLI listed the same 489 IDs, and
foreign-origin GET/preflight requests retained the documented insecure-mode CORS
behavior.

After the run, all five GOAD VMs were restored to the
`purplesploit-pre-full-matrix-20261206` snapshot and restarted. The three
disposable Docker fixtures and their isolated network were removed.

## Unified validation/store round — 06 December 2026

This continuation concentrated on the validation sets and the requirement that
web, CLI, and TUI use one target inventory, credential inventory, registry, and
execution broker. The live data root was isolated under `/tmp`; only the local
GOAD `192.168.56.0/24` network was targeted.

All 65 validation capabilities prepared successfully through web, CLI, and TUI.
The executor-backed discovery pass evaluated all 64 executor techniques against
GOAD (16 viable, 13 not viable, 35 unknown, 6 auto-exploit eligible); it did not
run auto-exploitation. The following live executions were then compared at the
public proof boundary:

| Capability | Web | CLI | TUI | Public proof |
| --- | --- | --- | --- | --- |
| LAPS | Same | Same | Same | LDAP read succeeded; stock-GOAD local login failed explicitly as `local_login_failed` |
| SECRETS-SCAN | Same | Same | Same | Complete: 308 entries, 296 files scanned, 8 fetched, 35,842 bytes, 9 findings |
| SAM-DUMP | Same | Same | Same | Complete; 2/2 steps |
| LSA-DUMP | Same | Same | Same | Complete; serial parity run 3/3 steps |
| NTDS-DUMP | Same | Same | Same | Complete; 1/1 step |
| DPAPI-BACKUP-KEY | Same | Same | Same | Complete; 1/1 step |
| DCSYNC | Same | Same | Same | Complete; 2/2 steps; also executed with the actual browser Run button |
| SHARE-LOOT | Same | Same | Same | Complete; 1/1 step; bounded partial state retained `partial:bounds_reached` and `partial:subtree_denied` |
| SIGNING-RELAY | Same | Same | Same | Complete; identical `[true, false]` posture steps and no error code |

The LSA batch initially returned one recovered account during concurrent remote
collection and two when serialized. Serial reruns on all three surfaces produced
the identical 3-step proof, establishing remote timing as the cause rather than a
surface implementation delta.

The actual browser retained capability, target, material-specific credential,
non-secret config/inputs, and the last public result through refresh and service
restart. Authorization confirmation deliberately reset to unchecked. DCSync,
SAM, LSA, and NTDS recovery flowed back into the same framework database used by
all surfaces. The final live inventory contained 21 canonical account identities
and 36 selectable secret materials; both `/api/v1/credentials` and the supported
validation credential API returned metadata only and no secret value.

Defects found and fixed during this round:

1. selected credential DC/domain hints overwrote the explicitly selected target;
2. registry validation runs had no recovery callback, so recovered credentials
   disappeared instead of feeding later executors;
3. the supported and compatibility validation routes still constructed a
   detached credential store;
4. unknown registry IDs produced the correct public broker envelope, then the
   workspace persistence layer changed it into a 404;
5. qualified recovered principals were stored as usernames, producing doubled
   labels such as `BRAAVOS\\BRAAVOS\\Administrator`; qualified and NetBIOS/DNS
   aliases are now normalized and folded while preserving the surviving account
   reference and every material type;
6. parallel CLI startup opened a no-op SQLite write transaction and plugin state
   writers shared one temporary filename; a 12-process stress run reproduced both
   races, and the fixed 20-process run passed 20/20;
7. the capability surface count was visually clipped in the desktop filter row.

The final repository gate for this round passed **8,426 tests**, with **1 expected
skip**, **0 failures**, and 70 pre-existing deprecation/marker warnings in 621.90
seconds. Ruff, Python bytecode compilation, JavaScript syntax checks, and
`git diff --check` were clean.

## Complete validation triplicate — 06 December 2026

The final continuation invoked **all 65 validation capabilities** through each
supported surface: web registry API/dashboard, `purplesploit-cli`, and
`purplesploit-tui`. Every invocation used the same registry provider,
`ExecutionBroker`, canonical target inventory, and material-specific credential
selector. This was execution coverage, not merely catalog or prepare coverage.

The major successful live chains included SAM/LSA/NTDS/DPAPI recovery, DCSync,
gMSA, pass-the-hash, writable-share canary write/read/delete, RBCD with verified
rollback, S4U2SELF, shadow credentials with automatic restoration, golden,
silver, diamond, and sapphire ticket forging, CA key backup with independently
verified cleanup, Certifried with disposable-account rollback, ADCS ESC1/2/3/4,
ESC9/10 and both account-rewrite variants, ESC15 client authentication, and the
full unconstrained-delegation chain. The latter captured MEEREEN$'s TGT through
the disposable controlled SPN, performed a scoped krbtgt replication proof, and
returned the identical four-step successful proof on web, CLI, and TUI.

Expected target/prerequisite outcomes also remained identical rather than being
promoted to success:

| Capability set | Live outcome on all three surfaces |
| --- | --- |
| BRONZE-BIT, CONSTRAINED-DELEG-PT | No constrained-delegation principal exists in the selected ESSOS fixture; ticket request remained incomplete |
| ADCS ESC5/7/14/16 variants | Returned their specific unconfirmed, pending, mapping, publication, or computer-credential prerequisite code |
| GPO-ABUSE | `gpo_abuse_not_confirmed`, with no write performed |
| Kerberoast/AS-REP/targeted roast cracking | Hash acquisition ran; the optional crack stage reported the absent RockYou wordlist |
| GOLDEN-CERT (initial run) | Exposed the final store-integration gap: CA-KEY-BACKUP proved recovery but its signing bundle was not retained in the canonical credential inventory |

The browser walkthrough also exercised the generated credential-binding controls,
selected the material-specific krbtgt AES key for GOLDEN-TICKET and the canonical
ESSOS-CA PFX for GOLDEN-CERT, and hard-reloaded the page. Selected capability,
target, primary credential, additional credential binding, config, inputs, and
the last public result survived refresh. Secret values were never rendered or
persisted in the workspace; destructive authorization correctly reset.

Additional defects corrected in this continuation:

1. PASSWORD-SPRAY was the last executor that required owner-only input files.
   It now accepts a canonical `spray_credential` selector and an optional bounded
   account list, resolving the password only inside the executor. A one-account
   live spray completed through all three surfaces.
2. Public proof projection collapsed actionable static errors to `unspecified`.
   The safe error-code allowlist now retains the executor's fixed prerequisite
   and verification codes. Live GPO-ABUSE and ESC14-C reruns confirmed matching
   codes on web and TUI; the CLI uses the same adapter.
3. UNCONSTRAINED-DELEG triggered coercion immediately after process spawn, before
   krbrelayx was guaranteed ready. The real process adapter now has an explicit,
   bounded readiness barrier for this executor.
4. A captured DC ticket could still fail on hardened SPN target-name validation
   because the recipe only attempted a full DRSUAPI dump. It now falls back to a
   secret-safe, scoped `-just-dc-user krbtgt` replication proof when the full
   request returns no krbtgt record.
5. CA-KEY-BACKUP returned a transient generic capability, so its verified PFX
   disappeared after cleanup and GOLDEN-CERT could not consume it. CA backup now
   emits a canonical PFX credential into the shared framework inventory.
   GOLDEN-CERT resolves that material through a dedicated `ca_credential`
   selector, materializes it in a private `0600` scratch file, and removes it on
   every path. The completed CA-KEY-BACKUP -> GOLDEN-CERT chain returned the same
   4/4 successful proof through web, CLI, and TUI. Ordinary authentication still
   rejects PFX material.
6. Credential-selector controls exposed every retained material even when an
   executor accepted only one kind, while the generic login selector also showed
   PFX entries it could never authenticate with. Accepted material types now flow
   through the shared parameter schema. The live browser showed only PFX entries
   for GOLDEN-CERT, only authentication material in the primary selector, and
   retained the selected ESSOS-CA PFX across a service restart.

The unconstrained-delegation fixture was disposable: its AD computer, callback
DNS record, two canonical credential records (operator seed plus recovered
material), listener processes, and temporary 4.7 GB helper image were all removed.
LDAP, the web credential inventory, and listening-port readback confirmed the
cleanup. No `PSUD*` account or credential remained.

The final focused gate passed **209 tests**. Repository-wide verification passed
**8,435 tests**, with **1 expected skip**, **0 failures**, and 70 existing
warnings in 576.01 seconds. Ruff, bytecode compilation, JavaScript syntax, and
`git diff --check` were also clean.

## Exhaustive local host audit and sink verification — 09 December 2026

The canonical username/password flow was exercised against a GOAD Windows host
(`192.168.56.22`) and a disposable Debian SSH container. The same
`aranum/privesc-enum` provider completed over WinRM, Impacket SMBExec, and SSH;
`aranum/fleet-privesc` then used one wildcard canonical credential to audit the
mixed inventory. With no service record it now performs a bounded
WinRM -> SMBExec -> SSH probe chain rather than returning
`transport_unresolved`. Host-scoped local Windows credentials resolve without an
AD domain and correctly add WinRM local-auth semantics.

The Windows audit completed all 8 checks and produced 627 coded observations.
The Linux audit completed all 6 checks. Every check writes a private evidence
artifact plus a secret-safe public manifest containing transport, technique ID,
command/evidence digests, return code, truncation state, and capture state. Public
results are grouped into actionable findings with the exact verification command,
procedure, expected signal, observed host/section, remediation, and reference.

All three surfaces now consume broker-private results through one canonical sink
function before releasing them. Live web, CLI, and TUI executions appeared in the
same execution history, assessment export, findings manager, graph, reports, and
browser dashboard without a service restart. A cross-process refresh fix prevents
one surface from overwriting another surface's findings. Graph state is rebuilt
from durable execution observations after restart.

The browser pass verified 632 historical audit findings with expandable procedures,
shared Validation target/credential context, `validation/SECRETS-SCAN` in the
dedicated Validation list, and persisted capability target, credential, inputs,
background choice, and last result after hard refresh. Destructive authorization
still resets deliberately. JSON, Markdown, HTML, PDF, and XLSX reports generated;
the 632-finding PDF completed in 43.73 seconds. Report buttons are locked during
generation so duplicate PDF jobs cannot be queued.

Final repository gate: **8,528 passed, 1 expected skip, 0 failed** in 455.61
seconds. The catalog contains **487 exact capabilities** (419 module operations,
65 validation capabilities, and 3 Aranum capabilities) on each surface.
