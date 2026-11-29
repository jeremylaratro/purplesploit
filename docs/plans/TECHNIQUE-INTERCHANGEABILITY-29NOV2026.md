# Technique interchangeability — execution plan

## Starting point

The runtime registry has 55 operator-dispatchable techniques. Forty declare a
credential producer, 30 mutate the target, and five ADCS request paths support
intentional access retention. The pinned Orange Cyberdefense item index has
707 rows: 53 claimed implemented, 13 partial, and 641 unmapped. A map row is
not automatically a distinct technique; some rows are alternate commands for
one operation. These counts describe reviewed claims, not full coverage.

The CLI already runs a scan → gain → rescan loop with two, three, and four hop
tests. The live owned-lab proof `ADCS-ESC13 → SHARE-LOOT` reused a retained
ticket in a later CLI invocation; it did not establish Domain Admin. This plan
extends that narrow proof into a registry-wide compatibility contract.

Implementation update: ESC1 now has the same opt-in, proved PFX/ticket retention
contract as the other request paths. An execution-level test runs real ESC1 →
stored-ticket re-scope → real DCSYNC through the generic autopwn loop. This is
an injected-runner proof of interchangeability; it does not claim an additional
live-lab ESC1 route.

## 1. Pairwise contract first

1. Inventory every registered executor's `pre`, `eff`, credential channel,
   principal, target binding, mutation policy, discovery probe, and required
   operator parameters. Publish a deterministic machine-readable matrix.
2. For every ordered pair of registered techniques, classify the handoff as
   `compatible`, `incompatible` (with a nature-based reason), or `unknown`
   (missing adapter or proof). A credential producer may feed any successor
   accepting that credential type and identity; a control grant may feed only
   actions whose target and rights match. No pair is credited merely because
   the two techniques can run separately.
3. Exercise every declared compatible pair through the generic planner and
   typed runtime handoff using fake tools. Require the successor to see the
   gained identity or capability, a fresh discovery result, its own probe,
   scope fence, confirmation gate, and cleanup or retention outcome. A pair
   classified `unknown` becomes an implementation or evidence task, never a
   passing test by omission.
4. Prove representative cross-family pairs through the installed CLI in the
   owned lab, including a share or host-file secret producer and a bearer
   credential producer. The independent harness must score the actual receipt.

**Exit:** every ordered pair is classified, every compatible pair has a
passing contract test, and at least two distinct producer families have live
handoff proofs. The compatibility report states which pairs remain unknown.

Initial registry inventory: `python -m purplesploit.validation.handoff_inventory
--matrix` lists all 3,025 ordered pairs among the current 55 techniques. It
marks 2,205 as *candidates* from declared state overlap or a possible credential
rescan, and 820 as *unestablished*. Candidate does not mean compatible or proved.
Twenty-five techniques have no static `pre` and 27 have no static `eff`; dynamic
hooks and intentionally standalone actions need individual review before a
pairwise yes/no claim.

## 2. Three hops, then four

After the pairwise gate passes, generate all *feasible* three-hop state paths
from the compatibility graph. Test identity re-scope and scan freshness at
each boundary, including a same-principal certificate ticket whose group
rights exist only in the retained ticket. Repeat for four-hop paths only after
the three-hop gate passes. Bound generated tests by equivalence classes of
credential and control channels while still checking every edge in the graph.

**Exit:** each feasible chain has a generic engine route, and the operator can
select or decline the proposed hop in the CLI. A live chain of each length is
required only where the authorized lab actually exposes that path; otherwise
the report records the missing lab precondition rather than a fabricated DA
claim.

## 3. Complete technique inventory in batches

Classify the 641 unmapped map rows by category and subject into `distinct
operation`, `alternate tool spelling`, `concept`, or `environment-specific`.
Review one category batch at a time. Each distinct operation gets an individual
module or a documented equivalent, a discovery probe, explicit input and
output capability types, a terminal proof, and an operator CLI route. Alternate
commands may share a module only when the same behavior is actually available.
Keep unsupported rows visible. Update the item claim ledger only after the
implementation and evidence exist.

**Exit:** all 707 rows have reviewed classifications; every distinct applicable
technique is dispatchable, chainable when its preconditions permit, and
independently scored. Partial and unavailable rows remain explicit until
their real gap is closed.

## 4. Access lifecycle and portability gates

Default cleanup remains verified rollback. `--retain-access` deliberately
preserves a proved path and marks it retained; unsupported writers fail before
mutation. Add retention adapters for reversible AD object writers one family
at a time, recording the exact object and grant left behind. Irreversible
effects need their own explicit policy and cannot be labelled cleaned.

No shipped runtime source may contain owned-lab hosts, domains, accounts,
subnet, templates, or credentials. The source regression gate covers this;
operator input and discovery supply all targets. Run an independent synthetic
non-GOAD fixture and a live authorized-lab proof for each new family. Secret
material stays in private stores and never enters receipts, plans, or logs.

## 5. Final release gate

For each batch: local tests → independent review → installed CLI proof →
independent harness score → CI → merge to `main`. Before declaring the whole
goal complete, confirm all item rows classified, all applicable modules and
compatible handoffs implemented, two/three/four-hop gates passed, no runtime
lab hardcodes, and the operator workflow documented from low-privilege scan
through verified DA or an honest no-path result.
