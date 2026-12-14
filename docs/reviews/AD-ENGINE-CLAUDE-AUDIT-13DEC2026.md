# AD engine — multi-model Claude audit (13DEC2026)

A 6-agent parallel Claude-family audit (Mythos cyber-top adversarial + 2 Opus + 3 Sonnet) of the
shipped AD engine (v8.6.0 S1 + v8.7.0 S2–S5). It found defects the earlier Codex rounds missed.
Each top item was independently re-verified by in-memory probe before acceptance.

## Verified HIGH-severity bugs (fixed in the hardening release that follows this doc)
| # | Area | Defect (verified) | Fix |
|---|------|-------------------|-----|
| A | security | **Value-borne secret leak.** Redaction is key-name-only; the aranum overlay stores the whole attribute bag (incl. `url`, `banner`, `line`, finding records) on the service node, and `sanitize_graph` strips raw keys only from *metadata*. A `cpassword=`/`url=https://admin:pw@…` value reaches the graph, `to_dict`, and the `-o` file. BloodHound `Properties.description` with a password is the same class. | aranum overlay stores only an allowlisted safe subset (no raw bag); `sanitize_graph` strips raw keys from node+edge *properties* too; `redact` adds value-scrubbing (URL userinfo, `cpassword`/`password:`/`pwd=`) + missing key substrings (`nt`,`lm`,`key`,`pass`,`ticket`,`ccache`,`cpassword`,`msfve`,`mstpm`); `_is_simple_safe` rejects hex/base64-looking values |
| C | correctness | **BloodHound↔ldapdomaindump join broken.** `adopt_existing()` ran only *after* the LDAP importers, so ldd/bloodyAD never saw BloodHound's `bloodhound:<SID>` nodes → every principal duplicated (UAC/delegation flags on one twin, ACL edges on the other). | call `adopt_existing()` immediately after the BloodHound import, before ldd/bloodyAD |
| D | safety | **`run_playbook` fails open** when the broker lacks `.registry` (membership check skipped) → an unregistered capability executes. | fail closed: no registry ⇒ reject every step |
| 9 | safety | **`confirmed_steps` type confusion.** `0 in {False}` and `1 in {True}` are true → `confirmed_steps=[False]` runs step 0; a `[True,False]` checkbox vector becomes `{0,1}` and runs two steps. | require `type(i) is int`; validate/`int`-coerce step `order` |
| 10 | safety | **`run_playbook` misreads the real broker result.** The live broker returns `PublicJobResult` (no `.public`), so status is `None` and `on_fail: stop` never fires. | extract status via the real result shape |
| 17 | correctness | **SID-less identity merge across different machines.** aranum `10.0.0.10/dc01` then `10.0.0.10/ws01` makes DC01 absorb into WS01 (sessions move) → false `AdminTo→HasSession→DA` path. | when no SID is supplied, reject candidates that carry *different* non-null SIDs from each other |
| B | hardening | `_CAP_RE` uses `$` not `fullmatch` → `"validation/GENERIC-ALL\n"` accepted. | `fullmatch` |
| 4 | correctness | `ad_classify` DC rule reads `is_dc`; BloodHound's key is `isdc`. | read both |
| 8 | correctness | Tier-0 RID check reads only `raw_source_id`/`objectid` (not alias SIDs where ldd/bloodyAD keep the SID); RID-500/502 absent. | read alias SIDs; add `-500`,`-502` |
| 19 | web | `ad-playbooks.html` puts `(p.steps||[]).length` into innerHTML unescaped → XSS via a non-array `steps` with a string `length`. | coerce to array / escape |
| 20 | web | Run-box suggested command interpolates unquoted `capability_id`/`target` (an AD-controlled label) → paste-to-RCE. | shell-quote the suggested command |
| 21/M1 | web | Graph is written before classification (page can't colour owned/target); path highlight matches by label not id. | classify before writing `-o`; match by node id |

## Design forks — ESCALATED to the owner (NOT fixed in the hardening release; need a decision)
1. **Control-right traversal (Mythos defect 1 vs the Codex S2-S5 review).** The Codex review required `WriteDacl`/`WriteOwner`/`Owns` (control) to NOT chain (they aren't an instant takeover); the current engine makes them a dead-end *leaf*. Mythos is right that this returns "0 paths" for the single most common real-world ACL escalation (`WriteDacl → grant self GenericAll → reset/shadow → compromise`). **Correct synthesis:** a control arrival is not an instant compromise, but it SHOULD enable a follow-on self-grant+takeover transition (extra step + cost) that then compromises the target. This changes the model and the test that currently asserts the "0 paths" answer. Owner decision needed on the follow-on model + cost.
2. **Real playbook execution (web+API agent + Mythos defect 11).** `run_playbook` passes `{"target": label}` and no `credential_ref`, but executors read `host`/`entity` and need resolved credentials + the right `Runtime` kind per `surface_kind`; a mixed-surface playbook breaks. Fix = route each step through an `invoke` closure over the existing `RegistrySurface.run()` (design provided). Larger refactor; decide scope.
3. **Capability-union reasoning (Opus F4 + Mythos defect 2).** DCSync rights split across two groups the owned user is in (the real EDC/DC split) is missed because the DCSync conjunction is computed statically per source node, not over effective membership. Route conjunctive-prerequisite targets to `chain_engine` (capability-set DFS).

## Larger coverage backlog (P0/P1 from the edge-coverage audit)
- **ADCS object ingestion + ESC1–ESC16 predicates** (P0): ~30 built executors are unreachable because cert object types are dropped at import and no ESC predicates exist.
- **Parse dropped SharpHound fields** (P0): `AllowedToDelegate`, `AllowedToAct`, `HasSIDHistory`, `DumpSMSAPassword`, `SPNTargets`, UAC flags → unblocks delegation/Kerberoast/ASREP/SID-history/sMSA.
- **Node-fact primitives** (P1): planner reads `node.properties` for `hasspn`→Kerberoast, `dontreqpreauth`→ASREP, `trustedfordelegation`→unconstrained (with a crack-dependence gate like `chain_engine.allow_crack`).
- **Coercion→relay + GPO scope (GP_LINK) + trust-attribute evaluation** (P1); k-alternative routes per target (additive, backward-compatible design provided); DnsAdmins, SqlAdmin/CanRDP/CanPSRemote/ExecuteDCOM local-exec edges.

## Not broken (verified by multiple agents)
Preview executes nothing; `execute` is identity-checked; MemberOf/TrustedBy directions correct;
DCSync never derived from a single right; `ad-attack-paths.html` SVG sinks all escaped;
ldapdomaindump/bloodyAD LDAP mapper carries only fixed attributes (so `unicodePwd`/LAPS values
from those two sources never enter the graph).
