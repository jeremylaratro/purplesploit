# ESC14 Scenario B live review

The owned lab used a disposable victim and target, with the target carrying
one `X509:<RFC822>` mapping. The victim was granted a temporary right to edit
its own `mail`. A published no-SID template was temporarily configured to
include the requester's email SAN without a UPN SAN. The DC's certificate
compatibility setting was temporarily enabled. These fixture changes were
outside product runtime and restored in `finally` cleanup.

Manual feasibility run `run-d0bae1` verified a newly issued PFX with the exact
email SAN, no UPN SAN, and no SID extension; target PKINIT and cache-backed
ticket access succeeded. It independently verified that the template
configuration returned to its identical parsed JSON snapshot, the KDC setting
was absent again, both accounts and the temporary ACL grant were removed, and
no PFX or ccache remained.

The installed operator CLI then ran `ADCS-ESC14-B` in `run-9ef0a6`. It returned
zero with `complete=true`, every proof step positive, and verified mail
rollback. External reads before fixture cleanup found victim mail back at its
empty baseline and the target mapping unchanged. The independent harness
scored the receipt `proved`. A second CLI run with `--retain-access`
(`run-39eddc`) also completed; its private store held both PFX and ccache,
while mail was restored. The harness scored it `proved` with
`--allow-retained`. The fixture removed that store after checking it. Both
runs restored the template and KDC baselines and removed disposable accounts,
grant, and loose bearer files.

Run `run-3bb6eb` repeated the retained CLI proof and exported the private PFX
only inside a fresh disposable directory. After mail was restored, that PFX
obtained another target-bound TGT. The reauthentication directory and private
store were then removed, and every fixture cleanup predicate again passed.

An injected-runner regression uses the real `ADCS-ESC14-B` and `DCSYNC`
executors through `autopwn.execute`: victim identity → ESC14-B target ticket →
re-scan as target → DCSYNC goal. This proves the typed handoff and operator
loop routing under controlled inputs; it is not a live B-to-DA chain claim.

Evidence is in `validation/esc14b-feasibility-20261130/` under the owned-lab
research campaign. The earlier `run-de0213` stopped before mutation because
the fixture had already set victim mail to the mapped address; its fixture
cleanup also completed. Product code contains no lab identity, host, template,
password, or registry change. The overall ESC14 mind-map item remains partial
because Scenarios C and D have different prerequisites and are still open.
