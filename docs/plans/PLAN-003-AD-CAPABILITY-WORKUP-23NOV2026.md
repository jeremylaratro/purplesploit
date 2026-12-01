# PLAN-003 — AD Tooling Harness Capability Workup (23NOV2026)

Status: **DRAFT / working outline** (ops-mode: fast-and-heavy toward a working outline; patch at
later reviews). Author: orchestrating session. Review: **cross-family review UNAVAILABLE this
session** — no `gemini` CLI on host and Sol/Codex usage-capped until 25NOV; structural capability
claims were source-verified by the author instead (see §2 "✓src"), and a true cross-family round is
deferred to D-9. Live execution gated on GOAD build `efc34a` reaching `installed`.

## 0. Purpose

For **every avenue in the Orange Cyberdefense AD mindmap (v2025.03)**, state whether our toolchain
(aranum producer + purplesploit integration) can (a) **execute** it, (b) only **detect/signal** it,
or (c) **gap** — then give a live GOAD execution plan, the expected truth, and the harness scoring
path. This is a capability assessment of the *tooling harness*, not a pentest report.

**Scope this round = 9 AD avenues.** SNMP is **deferred to the Linux section, after AD is complete**
(owner, 23NOV2026). The 9: share enum, NTLM-relay opportunities, BloodHound-from-owned, password
reuse (opt-in), local privesc, kerberoast/AS-REP, ADCS/ESC, LDAP, WinRM.

## 1. Hard constraints (non-negotiable this workup)

1. **Password reuse / spray is OPT-IN ONLY** (owner — lockout risk). No credential-attempt avenue
   fires without an explicit per-run opt-in flag. Precondition for any attempt: **pull the domain
   lockout policy first** (the OCD mindmap itself mandates this) and pace under threshold. Default
   posture is `--dry-run` / detection-only.
2. **NTLM-relay execution is NOT performed** without a separate owner decision. We *detect* relay
   candidates (SMB signing off) and coercion signals; we do not fire Responder/mitm6/ntlmrelayx.
3. **Libvirt read-only** (allowlist only). GOAD VBox guests are ours; the net0srv KVM guests are not
   touched.
4. **No GOAD credential fields in repo** truth/fixtures/results. Owned-principal seeds are referenced
   abstractly ("the owned-principal seed from the GOAD credential set, held out of the repo").
5. **No LLM in ad-lab-harness** (binding rule). purplesploit's `ai/*` layer is advisory only and is
   **not** part of any scored verdict.

## 2. Verified capability matrix (source-checked 23NOV2026)

Legend: **EXEC** = runs the technique; **DETECT** = identifies opportunity / signal only, hands off;
**GAP** = not implemented. "✓src" = confirmed in source this session.

| # | Avenue (OCD cat) | aranum | purplesploit | Net verdict |
|---|---|---|---|---|
| 1 | **Share enum r/w/juicy** (`authenticated`) | EXEC — `enum-smb.sh`: `nxc --shares` perms, `--spider_plus`, smbmap `-R`, anon `rpcclient`/enum4linux ✓src | EXEC — `nxc_smb` `op_list_shares`/`op_spider_*`/`op_download_pattern` (e.g. `*.xlsx`)/`op_upload_file` ✓src | **EXEC**. Juicy-file *content* hunting is SMB-pattern only; host-side grep is Linux-local (aranum standalones). |
| 2 | **NTLM-relay opportunities** (`mitm`) | DETECT — `_relay_candidates.txt` from `smb-security-mode`, PetitPotam `\pipe\lsarpc` signal + opt-in hint file ✓src | DETECT — PetitPotam *vuln check* only; **no** ntlmrelayx/Responder/mitm6 ✓src (absent) | **DETECT-ONLY**. Relay *execution* = **GAP** (needs listener+coercion trigger; owner decision). |
| 3 | **BloodHound from owned** (`authenticated`/`acl`/`delegation`) | EXEC — `bloodhound-python -c Default --zip` (+nxc `--bloodhound`), emits `BLOODHOUND_ZIP:` signal | EXEC — `nxc_ldap` `op_bloodhound_*` granular; `interop/bloodhound.py` ingest → `core/attack_graph.py` paths from owned principals | **EXEC**. aranum collects; purplesploit models ownership→paths. Path-reasoning not independently verified. |
| 4 | **Password reuse / spray** (`valid_user`) | EXEC (safe) — `spray-scheduler.py` pacing wrapper: `--threshold 3 --interval 30 --dry-run --stop-on <regex>` ✓src; refuses risky sprays, hints instead | EXEC (safe) — `core/credential_spray.py` `LockoutPolicy` (threshold=3, safe_attempts=1, max_lockouts=3, jitter, `LOW_AND_SLOW`), `can_attempt_user()` gate, sim mode; kerbrute `SAFE_MODE`; `reuse_campaign.py` | **EXEC — OPT-IN GATED**. `detect_lockout_policy()` is a stub (returns conservative) → must pull real policy first. |
| 5 | **Local privesc** (`low_access`) | EXEC — win `Invoke-PrivEscEnum.ps1` + granular `Get-*`; linux `linenum-fast`/`sudo-enum`/`suid-gtfobins`/`pwnkit`/`looney`/… ; bulk push over SMB/WinRM/SSH | DETECT — `op_check_privs` (`whoami /priv`), `op_list_admins` only; **no** LinPEAS/WinPEAS-style module | **EXEC (aranum)**. purplesploit = ad-hoc remote checks only. |
| 6 | **Kerberoast / AS-REP** (`authenticated`) | EXEC — `nxc --kerberoasting`/`--asreproast`; `GetUserSPNs -request`→`_kerberoast_hashcat.txt` (-m 13100); `GetNPUsers`→`_asrep_hashcat.txt` (-m 18200); kerbrute userenum | EXEC — `impacket/kerberoast` (`GetUserSPNs`), `impacket/asreproast` (`GetNPUsers`), `crack/hashcat` | **EXEC** (both). |
| 7 | **ADCS / ESC** (`adcs`) | EXEC — `certipy find -json` ESC1-11 ✓src; local `Get-ADCSMisconfig.ps1` ESC1/2/4; KB has ESC1-16 + ESC8-relay class | DETECT — `nxc_ldap op_adcs` (`-M adcs`) → `resource type=adcs` enum only; **no** certipy/ESC checks ✓src (absent) | **EXEC (aranum)**. purplesploit = enum-only. |
| 8 | **LDAP** (`no_creds`/`authenticated`) | EXEC — anon rootDSE; authed users/computers/SPN/AS-REP; delegation (unconstrained/constrained/RBCD); pre-2000; `auth_scope.py` skip-reasons | EXEC — `nxc_ldap` users/groups/computers/trusts/all-attrs + **ldap-signing check**; `impacket/finddelegation`; `impacket/getst` (S4U abuse) | **EXEC** (both). purplesploit adds S4U/RBCD *abuse*; aranum is enum+delegation-detect. |
| 9 | **WinRM** (`lat_move`) | EXEC — `enum-winrm.sh`: `nxc winrm` cred check + `-x 'whoami /priv'`; evil-winrm hint | EXEC — `nxc_winrm` (auth, PtH, exec); `impacket/psexec`+`wmiexec` lateral | **EXEC** (both). |

### Also present (not in the 9 but relevant)
- purplesploit cred-dump: `secretsdump` + nxc `op_dump_sam/_lsa/_ntds/_lsassy/_nanodump` (aranum has none by ethos).
- purplesploit `impacket/ticketer` golden/silver (offensive persistence — **out of aranum scope**).
- purplesploit SMB/host vuln checks: `op_ms17_010/_zerologon/_nopac/_smbghost/_printnightmare` (checks only).

## 3. Per-avenue live execution plan (vs GOAD `efc34a`, once `installed`)

Seed principal = the owned-principal seed from the GOAD credential set (held out of repo). Targets =
the 5 GOAD hosts / 3 domains in `truth/GOAD.json`. Each avenue: **run → capture → adapter → score**.

1. **Share enum** — unauth (`rpcclient -U ''`) then authed (`nxc --shares`, `--spider_plus`) across
   dc01/dc02/dc03/srv02/srv03. Capture share list + perms + any flagged files. Expected: SYSVOL/NETLOGON
   readable on DCs; writable shares flagged. Score: see §4 (needs a share-perm scored category — gap).
2. **Relay opportunities** — `enum-smb.sh` relay-candidate scan + PetitPotam signal vs each DC. Expected:
   GOAD DCs typically signing-required (few candidates) → verify detection fires correctly on any
   non-signing host. **No relay fired.**
3. **BloodHound from owned** — `bloodhound-python -c Default --zip` with seed creds; ingest via
   purplesploit `interop/bloodhound.py`; query `attack_graph` for paths from the seed principal.
   Expected: owned→DA path(s) GOAD is designed to expose. Score: edge/path presence (gap category).
4. **Password reuse** — **OPT-IN GATED. Default this run = `--dry-run`.** Pull lockout policy via LDAP
   first; only with explicit opt-in run `spray-scheduler.py --threshold 3 --interval 30 --stop-on
   'STATUS_ACCOUNT_LOCKED_OUT'`. Expected (dry-run): planned attempts enumerated, zero sent.
5. **Local privesc** — push `Invoke-PrivEscEnum.ps1` to a GOAD member (srv02/srv03) over WinRM via
   aranum bulk. Expected: MachineAccountQuota, LAPS readability, service/token findings GOAD seeds.
6. **Kerberoast / AS-REP** — `GetUserSPNs -request` + `GetNPUsers` with seed creds vs each domain.
   Expected: GOAD's kerberoastable SPNs + AS-REP-roastable users → hashcat-format files. Score: hash
   presence/count vs truth roastable set (gap category).
7. **ADCS / ESC** — `certipy find -json` vs the ADCS host(s) in truth. Expected: GOAD's ESC templates.
   Score vs `truth.adcs` (directory-graph scope already covers `adcs`).
8. **LDAP** — anon rootDSE + authed object/delegation enum vs the 3 DCs. Expected: users/computers/SPNs,
   unconstrained+RBCD delegation GOAD seeds. Score vs truth hosts/domains/trusts (existing scopes) +
   delegation (gap category).
9. **WinRM** — `nxc winrm` cred check + `whoami /priv` vs all 5 hosts. Expected: seed principal WinRM
   on its member host. Score vs truth `winrm:5985` services (authenticated-enum scope covers this).

## 4. Harness scoring reality + required extensions (THE harness finding)

The existing scorer (`adlab/score_tool.py` + adapters) scores **enum-level categories only**:
hosts, services, domains, templates, trusts, adcs — via 3 scope presets (`unauth-enum`,
`authenticated-enum`, `directory-graph`). **Capability-level outputs are not yet scoreable:**

| Avenue output | Current scoreable? | Extension needed |
|---|---|---|
| ADCS ESC findings | **Yes** (`adcs` in directory-graph) | truth.adcs must carry ESC detail to grade depth |
| WinRM / service reachability | **Yes** (authenticated-enum) | none |
| Hosts/domains/trusts (LDAP) | **Yes** | none |
| **Share perms (r/w/juicy)** | **No** | new `shares` category + truth share model + adapter field |
| **Relay candidates / coercion** | **No** | new `relay_candidates` category (detection-correctness scoring) |
| **BloodHound edges/paths** | **No** | new `graph_edges` category + truth edge set (owned→target) |
| **Roast hashes (count/users)** | **No** | new `roastable` category + truth roastable set |
| **Delegation (unconstr/RBCD)** | **No** | new `delegation` category + truth delegation set |
| **Privesc findings** | **No** | new `privesc_signals` category (host-local; may stay qualitative) |

**Implication:** avenues 1,2,3,6,8(delegation),5 can be *executed* and *captured* now, but only
*qualitatively* judged until the harness truth model + scope presets + adapters gain these
categories. Avenues 7,9,8(hosts/domains/trusts) are fully scoreable today. This gap is the core
deliverable of "a full workup of our tooling harness."

## 5. Deferred items / review log (ops-mode: log, don't block)

- **D-1** NTLM-relay *execution* absent in both tools (confirmed). Owner decision needed: add
  Responder/mitm6/coercer, or keep detect-only. *Blocks avenue 2 execution.*
- **D-2** purplesploit ADCS enum-only (no certipy/ESC). aranum covers it; decide whether purplesploit
  should gain parity or defer to aranum via interop.
- **D-3** purplesploit has no local-privesc enumerator; aranum owns it. Fine for now; note the split.
- **D-4** `detect_lockout_policy()` is a stub (returns conservative). Must wire real LDAP policy pull
  before any live spray. *Blocks avenue 4 opt-in execution.*
- **D-5** Harness scope presets + truth model lack 6 capability categories (§4). Biggest work item.
- **D-6** purplesploit native SNMP absent (only via aranum interop) — irrelevant now (SNMP→Linux).
- **D-7** purplesploit `ai/*` advisory layer: ensure it never enters a scored path (binding rule).
- **D-8** Juicy-file *content* scoring (not just filename patterns) undefined.
- **D-9** Cross-family review of this workup not run: `gemini` CLI absent on host; Sol/Codex
  usage-capped until 25NOV. Author source-verified the structural claims (§2). Run the independent
  cross-family round at the next review when a peer family is reachable (or install a gemini CLI).
- **D-10** **Adapter-path gap for ADCS (source-verified 23NOV2026).** §4 marks ADCS "scoreable: Yes"
  on the *truth + scope* side (`truth.adcs`/`truth.templates` exist; `directory-graph` scope covers
  `adcs`), but the *tool-scoring* path cannot populate those categories: `adlab/tool_adapters.py`
  has **no** `certipy`→receipt adapter. `from_aranum_inventory` emits `hosts`+`services` only;
  `from_purplesploit_observations` adds `domains`+`trusts`. Neither writes `adcs` or `templates`
  (only `observe_goad.py`, the lab *truth* observer, does). **Consequence for Phase A:** WinRM
  (services) and LDAP-hosts score end-to-end through existing adapters today; **ADCS does not** until
  a `from_certipy_json(find_json, truth, ...)` adapter exists. Build it against *real* captured
  `certipy find -json` output (adapter contract = normalize only what the tool reported; do not
  code it against a guessed schema). Also note `from_aranum_inventory` has no `domains` path, so
  LDAP *domain* scoring must route through purplesploit observations or gain an aranum domains path.
- **D-11** **`complete=True` service scoring treats `truth.services` as an exhaustive allowlist
  (PROVEN on live lab 24NOV2026 01:44Z).** First live-lab validation ran the full chain
  (`nmap` unauth → `from_aranum_inventory` → `score_tool --scope unauth-enum` vs truth): 5 hosts +
  45 services adapted with 0 errors; verdict `fail` (21 pass / 29 fail / 0 inconclusive) where **all
  21 passes are correct** (5/5 hosts + all 16 canonical truth services reachable) and **all 29 fails
  are `unexpected_observation`** — real services the lab runs (gc/kerberos/ldaps/netbios/rdp/rpc/
  winrm-ssl) that truth doesn't enumerate; zero missing/mismatch fails. Control (observation scoped
  to the 16 required services) → clean `pass` 21/0/0. So the pipeline is sound; the fabrication guard
  is right for `hosts` (exhaustive) but wrong for `services` (curated required-set). Fix options:
  (a) scope the producer's service report to the question, (b) make truth.services exhaustive, or
  **(c, recommended)** add a `services:{exhaustive:false}` scope flag that downgrades extra-service
  rows to informational. Does **not** block Phase A. Full record:
  `ad-lab-harness/docs/records/PLAN003-HARNESS-LIVE-VALIDATION-23NOV2026.md`.

## 6. Execution sequencing (once GOAD `installed`)

Phase order, fully-scoreable first so the harness proves itself before extensions:
**A.** avenues 9 (WinRM), 7 (ADCS), 8-hosts (LDAP) — score with existing presets end-to-end.
**B.** avenues 1,6,3,8-delegation — execute + capture; score qualitatively; spec the §4 extensions.
**C.** avenue 5 (privesc) host-local enum on a member.
**D.** avenue 4 (password) **dry-run only** unless owner opts in; D-4 fixed first.
**E.** avenue 2 (relay) detection-only; execution awaits D-1.

Review split (codex-interop, alternating): this workup doc → cross-family review (Gemini) before
executing Phase B extensions. Harness-extension code (§4) → Claude implements, peer reviews.

## 7. Open question for owner

- **D-1 (relay execution)** and **D-4 (lockout-policy pull)** are the only items that *block* live
  execution of their avenues. Everything else runs detect/dry-run safely. Proceed with Phases A–C + D
  (dry-run) + E (detect) immediately on `installed`, and surface D-1/D-4 as decisions? *(recommended)*
