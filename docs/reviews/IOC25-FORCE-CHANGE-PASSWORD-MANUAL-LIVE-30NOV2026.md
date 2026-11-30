# ForceChangePassword: controlled manual operator proof

The owned lab's disposable account fixture granted a low-privilege identity a
temporary ResetPassword ACE. A fresh `discover --bloodhound-rescan --proposals`
read that direct user edge, and the executor's own DACL probe confirmed the
right. The scan offered one bound `FORCE-CHANGE-PASSWORD` proposal for the
fixture account. A separate CLI invocation ran the proposal with the explicit
noninteractive destructive gate. The executor reset the password, then
authenticated as the target through a separate SMB request. Its receipt has
`complete=true`, `terminal_fact.kind=authn_success`, and `ok=true`.

The run placed one usable password in the isolated private credential store.
A third CLI invocation selected it and completed an authenticated rescan as
that identity. The private store retained mode 0600; none of its values
appeared in the public scan, run, rescan, or tool summary. The fixture removed
its temporary ACE and account, and an independent directory query confirmed
the account's absence.

This technique is inherently irreversible for an existing target because the
prior password is unavailable. The receipt records that limit and an
unverified rollback advisory even though the terminal proof succeeded.
Purplesploit keeps this candidate out of the automatic loop, which requires
verified rollback, while offering it for an operator's explicit manual
decision. No naturally occurring reset edge or downstream pair is claimed.

An earlier fixture run found the same proposal but failed its password-set
predicate; it removed both fixture changes. Instrumentation on the successful
run observed bloodyAD exit 0 and its expected success marker. Separately,
the installed CLI rejected a positional password beginning with `-` as an
option. The product now prefixes only those generated values with a fixed safe
character in both `FORCE-CHANGE-PASSWORD` and `GENERIC-ALL` reset pivots;
tests inject a leading `-` to pin this behavior. The first failure was not
instrumented, so its exact cause is unconfirmed. The positive live run
preceded that small hardening change.

Evidence root:
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/ioc25-force-change-fixture-20261130-r2/`.
SHA-256: scan `55f0fff47578b1e6d798edb7fdd9e0301a44ca0036a4ce8d306b86b2d24d8e58`,
run `9ef6422a8374a76e15c2c63514fcab671216b3016214c5c54fd0a8d5c128b595`,
rescan `4d1b7dae8e8b1df59a47560e5c389cbcdc8a9ff966d2e41841a10834161d7b33`.
