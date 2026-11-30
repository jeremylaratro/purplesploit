# ESC14 populated mapping and retention live proof — 29 November 2026

The owned GOAD lab was exercised through `purplesploit validate run ADCS-ESC14`
with `--retain-access`. Each run used a disposable computer identity to enroll
on the Machine template and a disposable user with a pre-existing mapping.
The fixture was created and removed outside product runtime code. No lab
identifiers are defaults in the executor.

The first run, `esc14-retain-live-5a467d`, exposed a genuine readback bug:
`bloodyAD` presented two `altSecurityIdentities` values on one semicolon-joined
text line. The executor reported `esc14_mapping_unconfirmed` and a dirty
rollback, then the fixture cleanup removed the temporary grant and accounts.
A separate format probe showed that `bloodyAD --json get object` returns the
individual values without losing punctuation. This change switches the
executor to that structured output.

Run `esc14-retain-live-00acad` used the corrected executor. The public receipt
reported `complete=true`, `retained=true`, and `dirty=false`, with no errors.
An independent directory read before fixture cleanup found the original
mapping **and** the newly added mapping. The private credential store held
both a PFX and ccache at mode `0600`. The fixture then restored its baseline,
removed the grant and both accounts, and cleared its disposable credential
store. Every setup, proof, and cleanup predicate in `fixture-result.json` is
true. Run `esc14-retain-live-dc5722` also completed; its initial external
mapping check used the same flawed text parser, so it is not the cited positive
mapping check. Its disposable credentials and fixture were likewise cleared.

Evidence is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc14-retain-live-00acad/`.
The private credential store is now empty. This proof establishes the CLI
retention choice and populated baseline behavior on a disposable target. It
does not add ESC14 Scenarios B–D or establish any new technique-pair coverage.

After the parser fix merged as PR #234, run `esc14-retain-live-174846` repeated
the fixture against product `main` at `317d8d3`. The fixture recorded its
target identity independently before execution. The CLI again reported
`complete=true`, `retained=true`, `dirty=false`; an external structured LDAP
read found both the baseline and new mappings before cleanup. PFX and ccache
were present in the mode-`0600` store. The disposable grant and accounts were
removed and the store was cleared. Evidence is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc14-retain-live-174846/`.

The harness `adlab.score_proof` scored that receipt against the fixture's exact
target truth: default policy returned `inconclusive` because access was
intentionally retained, while `--allow-retained` returned `proved` (one proved,
zero not proved, zero inconclusive). This truth facet is specific to the
disposable fixture; it does not turn ESC14 Scenario A into a static GOAD truth
claim for other accounts.
