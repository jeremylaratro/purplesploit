# Targeted Kerberoast: observed ACL to manual operator hop

In the owned GOAD lab, a low-privilege stored identity ran a fresh
`discover --bloodhound-rescan --proposals` with explicit DC and domain fences.
The graph exposed a GenericAll user target. Purplesploit rechecked that ACL
with its direct probe and offered a bound `TARGETED-KERBEROAST` command as an
alternative to `GENERIC-ALL`. A second graph target failed the direct probe
and received no proposal for this technique.

The operator ran the proposal in a separate CLI invocation. The executor
confirmed an empty SPN baseline before writing, then wrote a target-specific
SPN, obtained a service ticket hash, cracked it offline, and authenticated as
the target. It cleared the SPN and verified its absence. The final receipt
has `complete=true`, a positive `authn_success` terminal fact, and
`mutation.rollback.verified=true`. The recovered password entered the private
credential store as index 13. A separate `discover --as-cred 13` authenticated
as that account, collected a fresh graph, and offered further ACL candidates.
The scan, execution, and rescan used distinct CLI invocations.

The independent harness returned `not-proved: target_not_vulnerable` because
its reviewed truth facet lists a different, older Targeted Kerberoast fixture
and does not contain this newly observed target. This run therefore supplies
the executor's reauthentication and the separate authenticated rescan as live
evidence; it is **not** counted as a harness-scored proof for this target.
The earlier reviewed fixture proof remains separate. The complete IOC25 gate
is still open.

The first execution attempt under the container's nonroot user stopped at
`bloodyAD`: the installed pipx entry point lives below root's inaccessible
home directory. That receipt was incomplete and cleanup was verified. The
successful execution used the container user that owns the tool install. This
is a clean Kali packaging qualification gap, not a product target constant.
The updated executor also stops before mutation when the target has an SPN or
the baseline read fails, and uses John as a fallback if Hashcat has no usable
result. The full validation unit suite and focused regression tests passed.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-targeted-roast-20261130/`.
SHA-256: scan `9c0e5400018343127ad1176cf435a0f416ae7cc6a19993713c486f17e708de1c`,
corrected run `af1278a7d153623d8d55cbe154898914e1bce590c4c4a70b50eaf63e83dd68b3`,
separate rescan `a931b502b89a8eae1062ee6baf4f811c5afe6ae9dd1fa6db660b5b3a6ae0213e`,
harness score `43c64a32a9b3e2d24d71e66a9eeabaf8cc49672cf5f1cdfef873034c285c3003`.
