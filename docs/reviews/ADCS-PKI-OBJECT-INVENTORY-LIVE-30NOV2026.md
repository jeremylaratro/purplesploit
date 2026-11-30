# Read-only ADCS PKI object inventory — 30 November 2026

The ordinary `purplesploit validate adcs-pki-inventory` CLI used a low privilege
owned-lab account selected from the private credential store. RootDSE supplied
the forest Configuration naming context; an authenticated, bounded NetExec
query returned 75 objects under Public Key Services. The CLI exited zero and
saved a public `status: complete` report. A separate `bloodyAD get object`
read confirmed the reported Enrollment Services CA object and its
`pKIEnrollmentService` class. Neither command mutated AD.

The first run exposed an output limitation: NetExec showed only `top` for
`objectClass` and only one published template value on the CA object. The
module now reports neither field, avoiding a false claim of complete
multivalued attributes. The final run used that revised code.

The final public evidence is under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-pki-inventory-live-20261130/run-lk_pdg98/`.
Its temporary credential store was removed, and the fixture checked that the
known lab password did not appear in the transcript, report, or external
readback record.

| Public artifact | SHA-256 |
| --- | --- |
| `adcs-pki-inventory.json` | `0fb668d72be23ed28d2340881dfb0e7309f1ef76824eeec8da977d1135408fba` |
| `cli-transcript.txt` | `6fe130bfe4e691135c809255b1786a8f8ae5912e5df253a6972ad3bc04b72d80` |
| `external-check.json` | `7b5f7e48bf7d2cc8464e7aa55575546072202e177479a2aa901e2295c849d496` |

This implements the Orange map concept item `adcs/0/4` (get PKI objects
information) through an individual operator module. The current ledger is
ADCS 53 implemented, 2 partial, 19 unmapped out of 74; the full map is 70
implemented, 7 partial, 630 unmapped out of 707. Alternate Certutil/Certify
commands remain unclaimed. The result proves this read-only inventory route
on the observed lab, not ESC5 control or general ADCS completion.
