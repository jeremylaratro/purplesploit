# Runtime portability audit — 29 November 2026

The validation package must use operator inputs and discovery output for AD
domains, hosts, principals, CA names, templates, and credentials. The owned
GOAD lab is a proof environment, not a runtime default.

This pass removed GOAD-specific names, domains, host IDs, addresses, and proof
claims from `python/purplesploit` source, including operator-visible recipe
descriptions. Historical lab evidence remains in repository review documents
and unit-test fixtures. Existing built-in AD template names such as `User`,
`WebServer`, and `SubCA` remain recommended defaults because they are standard
template names; each is operator-overridable.

Gate: search the runtime package for GOAD, its known domain and host names,
lab accounts, and the `192.168.56.0/24` fixture subnet; expect no matches.
Run the validation suite and CLI tests after any change to runtime defaults.
This source audit does not claim that every technique works in every target
environment: each adapter still needs compatible tools, a reachable target,
an applicable finding, and a successful proof.
