# IOC25 ESC1 automatic candidate discovery and manual execution

From `net0srv`, an operator ran `purplesploit validate discover --proposals`
in the owned GOAD Kali container with a stored low-privilege credential and
one in-scope CA host. The command supplied no ESC1 CA, template, or target
selector. A fresh read-only ADCS inventory found exactly one ESC1
template/issuer pair on that host. The scan bound the observed template,
CA, and CA DNS host, and its separate ESC1 probe confirmed the same relation.
It returned a viable, complete proposal with a copyable run command.

The operator ran that command in a separate invocation. Certificate request,
PKINIT, and ticket-backed SMB access all passed. The receipt reports
`complete=true`, `terminal_fact.ok=true`, and verified destruction of the
issued PFX/cache for this proof-only run. The CA database request record
remains; the receipt carries the revocation follow-up advisory. An earlier
retained ESC1 run and a later manual administrator rescan/PTH execution are
documented in
[IOC25-ESC1-PTH-MANUAL-HANDOFF-LIVE-30NOV2026.md](IOC25-ESC1-PTH-MANUAL-HANDOFF-LIVE-30NOV2026.md).
No private credential value appeared in the public scan or run output.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-esc1-autofind-20261130/`.
Scan SHA-256:
`48e2831df3a29470b47c2f4021fff62a097c14debdf3fb7c8e2fb0b5e11fe66d`.
Run SHA-256:
`0589a26760e97a1d89e9fd05588093329667dc43aed1f412e901d5bddd7c7e5e`.

The automatic selector intentionally declines ambiguous, out-of-scope, or
incomplete inventories. This proof covers ESC1 on the observed CA/template;
it does not close the full IOC25 certification gate.
