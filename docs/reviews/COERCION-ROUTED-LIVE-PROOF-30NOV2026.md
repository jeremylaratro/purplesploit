# COERCION routed listener live proof

The owned-lab callback preflight selected the local Kali interface for the
configured DC route. The previous default used the DC's address as the
callback, which sent authentication away from the framework-managed listener.

With the route fix, the ordinary `COERCION` executor ran with a low privilege
domain account, `method=petitpotam`, and an empty `listener_host`. The listener
observed the DC machine account authenticate. The proof receipt had
`complete=true`, terminal `authn_success`, and no executor errors. The
independent `adlab.score_proof` run against the reviewed lab truth returned
`proved` (1/1, recall and precision 1.0). The diagnostic observed a listener
bind warning alongside the successful capture; its cause remains to be
isolated before using the class-wide automatic execution flag.

The lab-only driver, receipt, sanitized diagnostic, and score are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/coercion-route-20261130/`.
No password or captured authentication data is included here. This proves one
coercion vector and the callback handoff, not every selectable method or the
IOC25 relay recipe.
