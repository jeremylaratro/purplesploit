# ESC15 direct Client Authentication policy proof — 29 Nov 2026

The owned lab's operator CLI ran `ADCS-ESC15-CLIENT-AUTH` using a private
stored low-privilege account. The selected CA and V1 template issued a
certificate with the injected Client Authentication application policy. The
executor parsed the issued PFX, verified the policy extension, and authenticated
over LDAPS Schannel as the selected target account. Its public receipt has
`complete: true`, `terminal_fact.ok: true`, and
`mutation.rollback.verified: true`; all four steps succeeded. No PFX remained.

The credential was seeded from the owned lab configuration for this bounded
proof; the run does not claim an organic secret discovery. The private store
was removed. Four public files were checked against 30 known lab passwords
with zero matches. The CA retained an issuance record and the receipt includes
its serial for a revocation follow-up. A separate reviewed truth facet in
ad-lab-harness anchored the CA to `srv03` in `essos.local`; independent scoring
returned `proved: 1`, `not_proved: 0`, `inconclusive: 0`. The scorer checks the
target and rollback but cannot itself authenticate to Schannel; the positive
Schannel predicate is the executor's recorded observation.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc15-client-auth-scored-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| `receipts/ADCS-ESC15-CLIENT-AUTH.json` | `5b0e7f8da5cbd36b46a795def114d56fb6ba46a09ed779fab91c681547e9a52e` |
| `cli-report.json` | `0acc5b88e946552b98b34695c8187674a1d5c91016be3f8da75bf5b596d86293` |
| `score.json` | `f8860ea2e14398355ed0bfd455fa878a6a94e5a21b62d2fc39be777ce12b55b4` |

The exact mind-map rows `adcs/2/12` (ESC15 heading) and `adcs/2/13`
(Client Authentication request) now have verified operator routes. The existing
Enrollment Agent path continues to cover `adcs/2/14` and `adcs/2/15`.
