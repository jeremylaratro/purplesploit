# PLAN-003 composed-path identity handoff — 29 Nov 2026

A clean composed path can recover a usable credential even when a later edge
fails to establish its goal state. Autopwn now queues that identity ahead of
the remaining paths and standalone hops for the old identity. If the new
identity has no route to the goal, the old identity resumes after a fresh
scope/discovery pass and tries only unattempted candidates. Already executed
bound candidates are keyed by technique, host, parameters, and graph entity.
Dirty teardown still halts before any identity switch.

Two focused cases cover the handoff: a partial `FRONT → TERMINAL` composed
attempt yields a usable credential, and the new identity's `DCSYNC` reaches DA
before the old identity's `SHARE-LOOT` fallback; when that new identity has no
candidate, the old identity resumes and tries the fallback once. The public
report and audit exclude the recovered secret. All 1,644 validation tests,
Ruff, and `git diff --check` passed.

The owned GOAD unrestricted DA proof on 29 Nov exercised standalone credential
hops and the real BloodHound rescan/ranker. This change's partial composed-path
handoff has unit coverage but no separate live GOAD receipt yet.
