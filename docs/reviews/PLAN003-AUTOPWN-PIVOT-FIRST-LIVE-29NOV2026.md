# PLAN-003 pivot-first autopwn and ranked GOAD proof — 29 Nov 2026

Autopwn now follows a newly gained authentication identity before trying the
remaining candidates for the old identity. Untried candidates are retained as
a continuation: if the new path ends without reaching the goal, the old
identity is re-scoped, rescanned, and only its untried candidates are eligible.
Candidate identity includes the graph-bound target, so two ACL candidates on
the same DC are not conflated. Fresh identities run before continuations;
machine identities keep priority among fresh entries. All existing scope,
rollback, acceptance, kill, and hop/time gates remain in effect.

## Live GOAD result

A bounded run began without configured credentials. A temporary NFS `.env`
provided the real GOAD low-privilege `khal.drogo` credential. Its fresh
BloodHound collection produced a target-specific GenericAll candidate over
`viserys.targaryen`. The selected production discovery callback also produced
two viable candidates under `khal.drogo`, with `SHARE-LOOT` before `ADCS-ESC1`.
BloodHound ranking moved ESC1 first. After ESC1 recovered a usable
`daenerys.targaryen` credential with verified rollback, the driver followed
that new identity and DCSYNC proved `S_DA`. The deferred old-identity candidates
were not executed because the goal was reached. The three executed hops were
`SHARE-LOOT` → `ADCS-ESC1` → `DCSYNC`.

The public report contains one `path_candidates_projected` event, one
`path_candidates_ranked` event, and two `path_data_refreshed` events. The
independent ad-lab-harness scorer returned `proved: 2`, `not_proved: 0`,
`inconclusive: 0`, recall and precision `1.0` for the ESC1 and DCSYNC receipts.
Unit tests exercise the fallback continuation when the new identity is a dead
end; this live run reached the goal before fallback was needed.

The transient NFS fixture, collector archives, credential and loot stores, and
key material were absent after the run. No known GOAD password appeared in the
public evidence. The initial NFS credential was staged for this test; the run
does not claim a naturally exposed GOAD secret. The production probes were
selected for the bounded path, so unrestricted discovery choosing the entire
route remains an open requirement. Composed same-identity paths still use their
existing engine and are not yet deferred on a newly gained identity.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/autopwn-bh-ranked-pivot-first-goad-20261129/`.

| Public artifact | SHA-256 |
| --- | --- |
| `report.json` | `f30394cb5a922414f19b08488e40208be32df6f8a586ce879c41d75a22500f63` |
| `score.json` | `11ad2c74189aa63c3d2af95b8e81556beb90b263bdf2b255c0b5d1d5886a23e2` |
