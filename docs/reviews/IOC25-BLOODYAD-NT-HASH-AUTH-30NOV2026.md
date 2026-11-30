# bloodyAD NT-hash handoff correction

Several object-control and delegation executors previously passed an NT hash
to bloodyAD's `-H` option. The installed bloodyAD CLI defines `-H` as the DC
host and `-p` as a password or `LM:NT` hash. A produced NT hash therefore
could not be consumed reliably by these executors.

The shared argument builder now sends an NT-only value as `-p :NT`, preserves
an existing `LM:NT` pair, and sends the DC via `--host`. It serves
`ADD-MEMBER`, `FORCE-CHANGE-PASSWORD`, `GENERIC-ALL`, `GPO-ABUSE`, `RBCD`, and
`TARGETED-KERBEROAST`. The displayed command masks the secret argument.

The installed bloodyAD binary accepted the new helper's arguments for a
read-only directory object query using an already stored NT-hash identity.
Focused tests passed (65), as did the full validation unit suite (2171).
This confirms authentication syntax and read-only bind, not a new live proof
of each listed executor's mutation or rollback.
