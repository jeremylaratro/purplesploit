# Autopwn modularity gates — 29 Nov 2026

## Contract

Start with operator supplied low privilege credentials. Scan only the authorized
scope under that identity. A finding may select any registered executor. After a
successful execution, a typed, usable credential enters the private store and
becomes a new scan identity; a typed control or ticket capability may feed a
compatible composed path. Repeat until the configured goal is proved or a bound
or verified rollback stop is reached. A chain requires a real output to satisfy
the next input. Arbitrary pairs with incompatible inputs are not valid chains.
Interchangeability means fan-out: after A yields a usable credential, a fresh
scan under that identity can choose any viable B, C, or D. It also means order
independence where the same producers remain compatible in a different order.

No runtime selection may depend on a fixed GOAD host, domain, principal, path,
password, or hash. GOAD may supply live validation evidence only.

## Gates

1. **Inventory.** Enumerate every implemented executor and its declared input,
   output, credential producer, discovery, and auto execution contracts. Report
   unmapped or unsupported modules explicitly. Baseline observation: 48
   implemented executors, 25 with static `pre`/`eff`, 16 static seed reachable
   two edge paths. This is a code inventory, not a claim that all are usable in
   live environments.
2. **Two hops.** Exercise a real SMB and a real NFS share secret producer through
   the scan -> execute -> private credential store -> re-scope -> rescan boundary.
   The next executor must authenticate as the gained identity. Reject a location
   only secret or an unverified credential as a pivot.
3. **Three and four hops.** Test heterogeneous producers, one fresh scan per
   gained identity, exact execution order, no re-use of visited identities, and
   a real terminal proof at the last hop. Test hop/time limits, incomplete
   execution, out of fence destinations, and dirty rollback stop.
4. **Full registry contract.** For every registered technique, check that it is
   discoverable or explicitly operator selected and that its output has a typed
   consumer where chaining is semantically possible. A gap fails this gate; a
   synthetic executor cannot stand in for a missing production contract.
5. **Portability and proof.** Run the tests against neutral, configurable host
   and domain names, audit runtime code for fixed GOAD material, then perform
   bounded live validation on the owned lab. Keep secrets out of public reports.
   Merge only after the test matrix, peer review where required, and PR CI pass.

## Decision tree

- If a finding has a registered executable recipe and proves a usable credential,
  store it and queue its principal for a fresh scoped scan.
- If it proves a typed control or ticket capability, search for a consumer whose
  precondition and target binding match, then execute that composed path.
- If it proves only inventory or an unresolved secret location, retain the
  observation and do not claim an identity pivot.
- If execution is incomplete, the credential cannot authenticate, or rollback
  is unverified, do not advance through that edge. An unverified rollback halts
  the run.
- If no eligible edge remains, report the exact frontier exhaustion or bound.

## Unverified assumptions

- Every currently registered executor has a useful discovery route or an
  operator supplied selector. The inventory gate will verify this.
- The current `recovers_credentials` and `pre`/`eff` contracts cover every
  technique that can change identity or feed another edge. The inventory gate
  will expose omissions rather than silently treating them as complete.
- SMB share secret extraction can authenticate a recovered account in a neutral
  fixture. The two hop test will verify the actual producer and parser.
- A live four hop path exists in the owned lab. Synthetic four hop tests prove
  orchestration only; live proof must be recorded separately.

## Gate record (29 Nov 2026)

| Gate | Result | Evidence / remaining work |
| --- | --- | --- |
| Inventory | Typed contract proven; recipe coverage partial | All 48 implemented executors have a registered probe and enter discovery candidates. All 36 declared credential producers emit the shared typed `Credential` contract from a named secret; 25 have static `pre` and `eff`. Four are standalone observations/actions with no reusable output: ADCS-ESC10, COERCION, OPENSHARES-WRITE, SIGNING-RELAY. Seven recipes remain unverified and are excluded from automatic execution: BRONZE-BIT, CERTIFRIED, COERCION, GPO-ABUSE, LAPS, NTLM-RELAY, UNCONSTRAINED-DELEG. This type test does not establish that every recipe recovers a secret or is viable in every lab. |
| Two hops | Unit proven | Real SHARE-LOOT over SMB and NFS reads a named password, stores it privately, re-scopes, then real DCSYNC runs as the gained identity. |
| Three/four hops | Unit proven | 39 fan-out routes at depths two through four; all six orders of SHARE-LOOT, ASREP, and a third typed producer on SMB and NFS; real DCSYNC terminal. Synthetic third producer proves engine interchangeability, not that every production recipe works. An incomplete producer may retain its secret for operator review but cannot autonomously start the next scan. Existing autopwn tests cover bounds, fences, dirty rollback halt, incomplete outcomes, and visited identities. |
| Full registry contract | Open | Four standalone techniques cannot be causal predecessors without a typed reusable output. The seven unverified recipes stay gated. A per-technique producer/consumer and real discovery matrix is still needed before claiming every compatible production pair. |
| Portability / live proof | Live four-hop proven; full portability still needs more labs | Runtime-literal test rejects concrete GOAD domain, host, principal, and IP targets; neutral `lab.example` fixtures pass. ESC1/2/3/4/9/13 now require a discovered or operator-selected template instead of assuming a lab-named template. The owned lab reached `S_DA` through SHARE-LOOT → GENERIC-ALL → ADCS-ESC1 → DCSYNC, with both mutations verified rolled back and independent scoring `proved: 3`. The shipped CLI reached the same route using `--prefer-technique GENERIC-ALL`, without a custom Python discovery callback. The initial NFS secret was staged for the test, so this does not prove natural exposure or a selector-free route. |

The implementation and test gate can be merged as an incremental milestone;
the full registry gate remains open. Do not describe this as universal technique
interchangeability until every compatible production producer/consumer route is
audited.
