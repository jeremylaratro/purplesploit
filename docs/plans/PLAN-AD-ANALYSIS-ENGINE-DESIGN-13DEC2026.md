# AD analysis engine — Phase 4 research + Phase 5 design (13DEC2026, rev.2 post-review)

Companion to `PLAN-AD-ANALYSIS-ENGINE-12DEC2026.md`. Fills Phase 4 (research) + Phase 5 (design,
test plan, baselines). **rev.2** incorporates the cyber-top peer review
(`docs/reviews/AD-ENGINE-DESIGN-REVIEW-R1-13DEC2026.md`, VERDICT FIX-FIRST, 11 findings — all
accepted). The central correction: AD escalation is a **fact → derived-transition** model
searched by **capability-state cost search**, not a flat "edge = technique" map.

## Phase 4 — existing-state research (verified against source)

Reuse (do not rebuild): `core/attack_graph.py` (`AttackGraph`, `NodeType`/`EdgeType`,
`find_attack_paths`/`derive_attack_paths`, export), `interop/bloodhound.py` (BloodHound CE v5/v6 +
legacy → graph), `interop/importers.py` (`ImporterRegistry`), `interop/aranum.py` (bundle →
observations/findings), `validation/bloodhound_candidates.py`/`bloodhound_rank.py`,
`engine/chain_engine.py` (**capability-state search with `pre`/`eff` edges — the model to extend**),
`autopwn.py`, `playbook.py`, the 568-cap registry + `ExecutionBroker`.

**Verified existing-state limits (these are why the review is FIX-FIRST):**
- **L1 (F1):** `EdgeType` has only a generic `ACL_RIGHT`; BloodHound import covers membership, admin,
  sessions, trusts, generic ACEs — it omits `AllowedToAct`/`AllowedToDelegate`, `CanRDP`/
  `CanPSRemote`/`ExecuteDCOM`/`SQLAdmin`, `ReadLAPSPassword`/`ReadGMSAPassword`, `WriteSPN`/
  `AddSelf`, `GPLink`, `HasSIDHistory`, ADCS objects, and derived `DCSync`. The schema can't
  represent most escalations.
- **L2 (F2):** fresh nodes are `DISCOVERED`; `derive_attack_paths` searches only `TARGET`/
  `DOMAIN_ADMIN` and `DOMAIN_ADMIN` is simultaneously a start and a target → no classification pass
  means **zero paths**, and marking DA members as targets would falsely seed unowned DAs as starts.
- **L3 (F8):** node IDs embed node type and BloodHound uses `bloodhound:<SID>` → a BloodHound
  COMPUTER, an ldapdomaindump computer, and an aranum HOST with the same DNS **never merge**, so
  host/service facts never join principal ACLs (the overlay is inert).
- **L4 (F7):** `find_attack_paths` is DFS all-simple-paths, depth-capped at 10, stores every path,
  per owned-target pair — exponential and lossy on real graphs.
- **L5 (F9):** the importer retains whole unsupported records + all `Properties` in metadata, and
  `to_dict()` serializes metadata to the web-facing graph — an unguarded LAPS/gMSA/hash/key leak.

## Revised architecture — the AD transition catalog
A single pipeline, all stages on one canonical graph:
```
 4 sources ─► ingest (schema allowlist + redaction) ─► CANONICAL AD GRAPH
   (BloodHound, ldapdomaindump, bloodyAD, aranum)       (entity/alias index: SID→FQDN;
                                                          typed edges + host/svc facts)
        │
        ├─► CLASSIFY (independent facts): controlled | high-value tier | operator-target
        │
        ├─► AD TRANSITION CATALOG (versioned): each transition = {prereq facts (AND),
        │     effect (new capability/control), automation ∈ {automatable, manual-actionable,
        │     advisory}, confidence, cost} — derived from normalized evidence (BloodHound CE's
        │     own fact→derived-edge post-processing is the model; e.g. GetChanges ∧ GetChangesAll
        │     ⇒ DCSync; AllowedToAct(existing) ⇒ RBCD-S4U; ESCx ⇒ composite predicates)
        │
        └─► CAPABILITY-STATE SEARCH (extend chain_engine): multi-source uniform-cost/A* over
              (principal, acquired-capabilities) state, dominance pruning, budgets, top-K,
              structural edges cost 0, each exploit counted once ─► ranked escalation paths
                   │
                   ├─► S3 Cytoscape attack-path page
                   └─► S4/S5 playbook recommend → edit → broker-executed tasker
```

## Phase 5 — per-sprint design (review incorporated)

### S1 — canonical AD graph: ingestion, schema, identity, redaction (closes G1,G2,G3,G5,L1,L3,L5)
1. **Extend the schema (L1/F1).** Add the missing edge semantics as typed edges or structured
   `acl_entries`: delegation (`AllowedToAct`, `AddAllowedToAct`, `AllowedToDelegate`,
   `TrustedToAuthForDelegation`, unconstrained), remote access (`CanRDP`, `CanPSRemote`,
   `ExecuteDCOM`, `SQLAdmin`, `AdminTo`), credential-read (`ReadLAPSPassword`, `SyncLAPSPassword`,
   `ReadGMSAPassword`, `DumpSMSAPassword`), `WriteSPN`, `AddSelf`, `Owns`, `GPLink`,
   `HasSIDHistory`, ADCS (CA, template, enrollment, EKU/app-policy, SID-ext), and the derived
   `DCSync`. Use the current BloodHound `valid_edges.json` as the compatibility manifest and keep
   the trust split (`SameForestTrust` traversable, `CrossForestTrust` not, `AbuseTGTDelegation`/
   `SpoofSIDHistory` conditional — F5).
2. **Extend BloodHound ingestion** to populate all of the above (currently drops them).
3. **New importers:** `ldapdomaindump` (domain_{users,groups,computers,policy,trusts}.json → nodes
   + MEMBER_OF/CONTAINS + UAC-flag properties + ACLs when `-a`); `bloodyAD` (binary name
   `bloodyAD`; parse `get writable --detail`/`get object`/`get children`/`get membership` → ACL
   edges from the owned principal). Both installed on this host.
4. **aranum overlay = BUILD, not verify (G3):** `import_aranum_bundle` emits observations/findings
   only — no graph nodes (verified). Add host/service node+edge emission (SMB signing state, HTTP/
   HTTPS web-enrollment/ESC8, LDAP(S)+CBT/EPA posture, MSSQL, WebClient/coercion reachability) onto
   the canonical COMPUTER.
5. **Canonical entity/alias index (L3/F8):** resolve identity by domain-SID/object-SID first, then
   normalized FQDN + verified aliases; attach host services to that one canonical computer.
   Identity equivalence is an index, **never a traversable attack edge**.
6. **Secret policy (L5/F9):** schema allowlist + recursive secret redaction at ingest AND at
   graph/API serialization. Store only facts ("principal may read gMSA password") + opaque
   credential-store references — never raw records, returned secret values, or command lines. Drop
   the retain-unsupported-records behavior for web-facing output.
7. **`ingest_ad(sources) -> AttackGraph` (G5):** merge any subset of the four + live collector into
   one redacted, deduped graph + stable JSON.
8. **Evidence metadata (F11):** every node/edge carries source, collection status, timestamp,
   confidence; a positively-empty result ≠ uncollected. Missing signing/CBT/WebClient/ADCS data →
   `unknown`, never "safe".
**Files:** `core/attack_graph.py` (EdgeType + redaction-aware `to_dict`), `interop/bloodhound.py`
(extend), `interop/ldapdomaindump.py` + `interop/bloodyad.py` (new), `interop/aranum.py` (overlay),
`interop/identity_index.py` (new), `interop/ad_ingest.py` (new), `interop/importers.py` (register).
**Tests (golden, offline):** per-source node/edge assertions incl. the new edges; cross-source SID/
FQDN merge (BloodHound COMPUTER + ldapdomaindump computer + aranum HOST → one node, union of
facts); **sentinel-secret tests** across nodes/edges/metadata/diagnostics/API/logs (must be absent);
UAC-flag + evidence-freshness propagation. **Baseline:** committed-fixture node/edge counts.
**Rollback:** adapters additive; schema additions are backward-compatible.

### S2 — AD transition catalog + capability-state search (closes G4,L2,L4; F2–F7,F11)
1. **Classification pass (L2/F2):** three independent facts — `controlled` (evidenced creds/session,
   operator-seed, provenance-tagged), `high-value` tier (Tier-Zero users/groups, DCs, CAs/PKI,
   identity infra, privileged service accounts, sensitive servers), `operator-target` (explicit).
   Search seeds starts **only** from `controlled`; targets = high-value ∪ operator-target. Fixes the
   DA dual-role.
2. **Versioned transition catalog (F3,F4,F5,F6):** replace the flat edge→technique map. Each
   transition declares prerequisite facts (AND), effect, automation status, confidence, cost. Key
   corrections baked in:
   - structural (`MemberOf`, `Contains`, `GPLink`, `HasSIDHistory`) = zero-cost propagation, **not**
     techniques;
   - `GetChanges ∧ GetChangesAll ⇒ DCSync` (derived conjunction, possibly via two nested groups);
   - control rights are two-stage: `WriteDacl`/`WriteOwner`/`Owns` ⇒ *control* then a target-typed
     second op (`Owns`⇒WRITE-DACL, not WRITE-OWNER); `GenericWrite` expanded by target class
     (user→SPN/key-cred, group→membership, computer→RBCD/key-cred, GPO→policy) — not GenericAll;
     `AllExtendedRights` expanded by class (domain→replication, user→password-reset);
   - delegation families separated: existing `AllowedToAct` ⇒ RBCD **S4U** (already configured — do
     not re-run the configure-RBCD executor), `AddAllowedToAct`/`WriteAccountRestrictions` ⇒
     configure-RBCD (needs a controlled SPN account; MAQ>0 is one way to get one, not an edge);
     `AllowedToDelegate` ⇒ constrained delegation (needs target SPN + protocol-transition state);
     unconstrained needs host control + coercion + privileged auth arrival;
   - host-access transitions: `AdminTo`/`CanPSRemote`/`ExecuteDCOM`/`CanRDP`/`SQLAdmin` ⇒ host access
     then credential/session collection; `HasSession` is a **stale-credential-exposure prerequisite**,
     not automatic user compromise;
   - credential-read: `ReadLAPSPassword`/`SyncLAPSPassword`⇒LAPS, `ReadGMSAPassword`⇒GMSA-READ,
     `DumpSMSAPassword`⇒its own transition — each controls only the named identity;
   - `WriteSPN`⇒TARGETED-KERBEROAST; `AddSelf`/`AddMember`⇒ADD-MEMBER (AddSelf adds only the actor);
     UAC `DONT_REQ_PREAUTH`⇒ASREP, `TRUSTED_FOR_DELEGATION`⇒unconstrained-deleg prereq.
   - **ADCS (F6):** explicit composite predicates per ESC1–ESC17 (effective enrollment, template
     publication, EKU/app-policy, approval/signature, CA trust, strong binding, SID-ext state, CA
     rights, issuance-policy links, endpoint/EPA, RPC packet privacy); ESC4 = template control →
     mutate → enroll; ESC7 = ManageCA/ManageCertificates; ESC8≠ESC11 transports. Unsupported ESCs
     are `manual-actionable`, not dropped.
   - **Relay (F6):** transport-specific predicate matrix — victim (coercion method present, outgoing
     NTLM, reachability; WebClient≠PetitPotam), SMB target (signing off + useful action), LDAP
     (NTLM negotiation + signing; LDAPS needs CBT not blocking), ESC8 (HTTP/HTTPS web enrollment +
     EPA/CBT + usable template + enroll rights + CA chain + relayed identity; **SMB signing
     irrelevant** to the HTTP target), ESC11 (reachable ICPR without packet privacy). These
     predicates come from the aranum/ADCS overlay (S1).
3. **Three-valued automation (F3):** `automatable` (registered technique + all predicates bound) /
   `manual-actionable` (valid path, no module/predicates unbound) / `advisory` (insufficient
   evidence). The search includes automatable + manual-actionable (so real paths aren't hidden);
   only `automatable` steps may auto-populate an executable playbook step.
4. **Search (L4/F7):** multi-source **uniform-cost/A\*** over `(principal, acquired-capabilities)`
   state extending `chain_engine`; dominance pruning, explicit budgets, top-K, deterministic
   tie-break; structural propagation cost 0, each exploit counted once, a raw prereq edge and its
   derived edge never both count. Replaces DFS-all-paths.
5. **Output:** ranked paths with per-transition prereqs/effect/automation/confidence/cost — consumed
   by S3/S4.
**Files:** `validation/ad_transitions.py` (new, versioned catalog), `validation/ad_classify.py`
(new), `validation/ad_search.py` (new, extends `engine/chain_engine.py`), extend
`validation/bloodhound_candidates.py`. **Tests:** fixture graphs with known routes — existing-RBCD
via AllowedToAct (S4U, not reconfigure); DCSync only when both replication rights present; ESC8
found iff HTTP-enrollment+coercion present even with SMB signing on; unsigned-SMB NOT reported
without a coercible victim; operator-seed DA ≠ escalation; structural edges cost 0. **Gates to show
RED:** "advisory/manual edge must not be `automatable`", "operator-seed ≠ escalation", "derived edge
needs all prereqs" — each proven by a mutation that falsely promotes it. **Baseline:** path/
transition counts per fixture.

### S3 — Cytoscape attack-path page (G6) · S4 — playbook schema + recommender (G7) · S5 — editor/tasker (G8)
S3: read-only page from an analysis endpoint (redacted graph + ranked paths); owned/target/path
styling; click path → S5. S4: playbook = JSON DAG of **automatable** transition steps (capability_id
+ bound params + edge-condition + on-success/fail); recommender maps a path → playbook; manual steps
listed, never auto-executable. S5 (**orchestration safety, F10**): every DAG step — incl. retries,
failure handlers, rollback, operator-edited params — makes a **fresh** `ExecutionBroker` call so
destructive-confirm/authorizer/fence/effective-target re-evaluate per step; no blanket
`confirm_destructive`; the tasker never calls registry `prepare/submit` directly; secret outputs flow
as broker-owned opaque capability refs / in-memory chain state, never playbook JSON or browser
events; cancellation drains verified teardown before later branches. A `playbook run` verb is added
to registry/CLI/TUI (one backend → closes the known web-vs-CLI workflow-parity gap). S6: reporting.

## Peer-review findings disposition (round 1 — all 11 accepted)
| # | Sev | Finding | Where addressed |
|---|---|---|---|
| 1 | BLOCKER | Schema/ingestion omit most escalation edges | S1.1–S1.2 (extend EdgeType + BloodHound import; valid_edges.json manifest) |
| 2 | BLOCKER | No ownership/target classification; DA dual-role | S2.1 (three independent facts; seed only from controlled) |
| 3 | BLOCKER | Flat edge=technique; no AND-conditions/derived edges | S2.2 transition catalog + S2.3 three-valued automation |
| 4 | HIGH | Priority-0 edge taxonomy errors (Owns, GenericWrite, AllExtendedRights, host-access, LAPS/GMSA, WriteSPN/AddSelf) | S2.2 (corrected mappings) |
| 5 | HIGH | Delegation/trust correctness | S2.2 (delegation families; trust split kept in S1.1) |
| 6 | HIGH | ADCS ESC1–17 + relay need composite predicate matrices | S2.2 (ADCS + relay predicates; S1.4 overlay; Certipy/ADCS enricher if needed) |
| 7 | HIGH | DFS all-paths won't scale/loses routes | S2.4 (uniform-cost/A* capability-state search) |
| 8 | HIGH | Cross-source identity never reconciles | S1.5 (canonical entity/alias index) |
| 9 | HIGH | Credential-material leakage into graph/web | S1.6 (allowlist + recursive redaction; sentinel tests) |
| 10 | HIGH | Tasker could bypass per-invocation broker gates | S5 (fresh broker call per step; opaque secret refs) |
| 11 | MEDIUM | Evidence freshness / negative inference | S1.8 (status/timestamp/confidence; missing→unknown) |

## Decisions (owner 12DEC2026) & next steps
D1 CE+legacy · D2 in-process (capability-state search, no neo4j) · D3 Cytoscape · D4 broker-executed
playbooks · S1→S2 first. **Next:** owner reviews this reframed design (the transition-catalog model
is a material change from the skeleton) → then build S1, then S2. Possible added tooling (authorized):
a SharpHound-CE/Certipy ADCS enricher if the four sources lack ESC/relay predicate attributes.
