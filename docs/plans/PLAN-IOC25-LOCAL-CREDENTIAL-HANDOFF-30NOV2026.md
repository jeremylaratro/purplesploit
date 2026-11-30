# IOC25 local credential handoff: LAPS to SAM read

Status: pieces 1–4 passed, including an independently scored live LAPS →
SAM-DUMP pair on an authorized disposable fixture. Piece 5 remains open.
See `docs/reviews/IOC25-LAPS-SAM-PAIR-LIVE-30NOV2026.md` for evidence.

## Current falsifier

The credential adapter records `HOST\\user` with `domain=HOST`. The private
store retains that value. `--as-cred` currently replaces `config.domain` with
the credential's host realm. A subsequent `SAM-DUMP` can then form the wrong
authentication mode and receipt domain, especially when a proof host alias is
present. Domain identities and member-local identities need separate routing.

## Contract

- A recovered credential carries an explicit `domain` or `local` auth scope.
  Local scope includes the host identity that issued the credential. The scope
  is producer-declared, not guessed from backslash syntax: `OTHERDOMAIN\\user`
  may be a domain identity.
- Selecting a domain credential changes the active AD identity as today.
  Selecting a local credential keeps the engagement AD domain and DC, uses the
  bare local username, and binds authentication to its host. A mismatched host
  fails before any network command.
- A local credential may feed host-local SMB consumers such as `SAM-DUMP` and
  compatible share or service checks. It cannot silently authenticate to an
  unrelated host or AD LDAP. The operator can see the host binding in private
  credential metadata without seeing the secret.
- Public receipts use the engagement domain and target host alias; they never
  include credential values or private store paths. Manual `--as-cred` and
  automated hopping consume the same typed scope.

## Executable pieces

| Piece | Change | Exit check |
| --- | --- | --- |
| 1. Typed producer | Mark LAPS and local SAM hashes as host-local credentials; persist that metadata privately | Passed: store round-trip and old domain-store compatibility tests |
| 2. Identity selection | Keep AD scope when selecting local credentials; expose host binding to executors | Passed: `--as-cred` same-host and wrong-host tests; domain credential unchanged |
| 3. First consumer | Make `SAM-DUMP` use local SMB authentication only for matching local host | Passed: unit pair test and wrong-host no-command test |
| 4. Operator proof | Run LAPS then SAM-DUMP as separate ordinary CLI commands on a disposable local-admin fixture | Passed: both independently scored; stored credential used; fixture and private files cleaned |
| 5. Expansion | Inventory other local SMB consumers and automatic rescan boundaries | Compatible-pair matrix and three-hop route without cross-host leakage |

Decision tree: if a credential declares AD scope, use its domain principal and
AD scan; if it declares local scope and the next target matches its host, use
local SMB auth and a host-fenced scan; otherwise reject the proposed edge.
Unknown scope remains unresolved until the operator classifies it. No fixture
host, account, password, domain, or address belongs in product runtime.

Unverified assumptions: `SAM-DUMP`'s read and local RID-500 hash login will
complete under a newly created local administrator on the owned fixture;
NXC's temporary output behavior and the independent scorer's target mapping
must be checked live. A single successful LAPS read does not close this plan.
