# PLAN-003 Automation Roadmap — full OCD mind-map coverage, in tranches (24NOV2026)

**Goal (owner):** every item in the OrangeCyberdefense AD mind-map (17 categories, ~567 techniques)
must be **capable of automation** — automatically *found* (detection) and, where it's an exploit,
automatically *validated* (proof chain, harness-scored). Built operator-driven per the UX spec
(claude-mem #66142): operator sets inputs → auto-enumerate → offer to validate → recommended+overridable
params → execute (with rollback) → score.

**Coverage principle:** cover every *technique/avenue*, best-of-breed tool per technique — not every
redundant tool variant the map lists (e.g. one reliable psexec, not all five). A technique is "done" when
the framework can detect it and (if exploitable) validate it with a harness-scored proof + rollback.

**Sizing:** one coherent 2–3 category set per tranche; each tranche is independently shippable, reviewed,
and merged before the next. Recipes already proven (#66146) seed tranches 2–3.

## Tranche order (owner 24NOV2026): the 11 proven FIRST, then triage the rest by 2026 prevalence

Order updated per owner: (1) start with the 11 already proven; (2) triage everything else by how common
the technique actually is in 2026. A 2026-prevalence scan (sources below) confirms the 11 proven already
cover the top-tier 2026 techniques (kerberoasting is the single most-cited; relay/coercion + LLMNR,
ADCS ESC1-13, the delegation trio, AS-REP, shadow-creds all top-listed), so "the 11" and "most common
2026" coincide. Full forest compromise typically chains ~3-7 of these.

| T | Name | Techniques | Status |
|---|------|-----------|--------|
| **T0** | **Chassis** | framework core (config→enum→findings→recommend→execute→score), aranum detection wiring, S0 proof scoring, ValidationExecutor interface + recommendation/override + rollback | **IN PROGRESS** (Opus scaffold) |
| **T1** | **The 11 proven** (= 2026 top tier) | ADCS-ESC1, NTLM-relay, kerberoast, AS-REP, unconstrained-deleg, constrained-deleg-PT, RBCD, coercion/PetitPotam, shadow-creds, LAPS, openshares-write | recipes PROVEN (#66146) — **encode first** |
| **T2** | 2026 Tier-A (very common, post-11) | DCSync (dump krbtgt/all), NTDS.dit dump, credential dumping (LSASS/SAM/LSA/DPAPI, secretsdump), Pass-the-Hash / Pass-the-Ticket / OverPass, password spray (lockout-safe), LLMNR/NBT-NS/mDNS poisoning (Responder, pairs w/ relay) | recipe-known |
| **T3** | 2026 Tier-B (common) | lateral exec (psexec/wmiexec/smbexec/winrm/mssqlclient), golden/silver/diamond tickets, ACL abuse (GenericWrite/GenericAll/WriteDacl/targetedKerberoast/GPO), GMSA read, trust abuse (child→parent SID-history, cross-forest, mssql links), known n-days (noPac, PrintNightmare, Certifried, Zerologon) | design |
| **T4** | 2026 Tier-C (situational / profile-dependent) | SCCM (sccmhunter/SharpSCCM — needs SCCM profile), workstation-local privesc (SeImpersonate/potatoes, UAC/AppLocker bypass — needs WS01), n-day service exploits (Tomcat/JBoss/Log4Shell/Veeam/GLPI — needs vuln-service targets), niche persistence (DCShadow, DSRM, Skeleton Key, Custom SSP) | GAP — needs extra lab profiles |

T1–T4 span all 17 OCD categories / ~567 techniques; T0 is the chassis they plug into. Coverage is tracked
per technique so the long tail (tool variants, rarer items) is filled within its tranche until the whole
mind-map is covered.

### 2026-prevalence basis (sources)
Qualitative (no firm published per-technique stats found; triage is reasoned from current guidance):
- Microsoft, *Guidance to mitigate critical threats to AD DS in 2025* (Dec 2025): kerberoasting + relay highlighted.
- PentestFactory, *Securing Active Directory … 2026*: ADCS "hottest vector" post-SpecterOps.
- ManageEngine / QuestSys explainers: LLMNR/NBT-NS poisoning, unconstrained delegation, weak service-account passwords, DCSync, PtH/PtT.
- arXiv 2610.04243 (*Autonomous AD Exploitation … GOAD benchmark*): ESC1-13 classification; ~3-7 techniques chained to forest compromise.
Refine with firm data (SpecterOps/Mandiant/Sophos annual reports) when available; re-triage if it shifts.

## Sequencing rationale
Chassis first (T0), then the proven top-tier (T1) so the framework immediately automates what matters most
in 2026. Then descending prevalence: Tier-A high-frequency post-exploitation/lateral (T2) → Tier-B common
(T3) → Tier-C situational + profile-dependent that need extra lab setups (T4). Within each tranche, fill the
category's long tail (variants/rarer items) to completion before moving on.

## Per-tranche cycle (dev-methodology)
Each tranche: gap list vs its mind-map categories → plan (Opus, peer-reviewed) → build parameterized
executors (encode recipes; recommended+overridable params; rollback for mutating) → test (incl. the
fabrication/rollback gates RED→GREEN) → score coverage (how many of the category's techniques the
framework now detects/validates) → merge. Cross-family codex review folds in when uncapped (25NOV+).

## Invariants (every tranche)
Operator-driven + opt-in; recommended-default + overridable params everywhere a target/principal is needed;
mutating validations require verified rollback; recovered secrets redacted in artifacts; authorized targets
only; classifier-denied ops surfaced to the operator (accept-edits protocol); harness (S0) is the
independent judge of every proof. Best-of-breed tool per technique (not every variant).

## Definition of done (whole effort)
Every mind-map technique has: (a) a detection path in the framework, and (b) if exploitable, a parameterized
validation executor emitting a harness-scored proof.v1 with rollback — or is explicitly marked
profile-dependent (T7) with the lab profile it requires. Measured as per-category coverage %, rolled up to
a mind-map-wide coverage number.
