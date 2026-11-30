# IOC25 host-admin handoff: pass the hash to LSA read

The current `PASS-THE-HASH` executor proves a host-bound `local_admin:<host>`
capability. `LSA-DUMP` has a working local-auth NetExec read path inherited
from `SAM-DUMP`, but explicitly rejects local credentials and declares no
consumer edge for that host-admin capability. This prevents a valid
`PASS-THE-HASH → LSA-DUMP` handoff.

## Executable steps

1. Confirm in the owned lab that a recovered member-local RID-500 hash both
   authenticates with an admin marker and reads LSA records through NetExec.
   **Observed 30 Nov:** four SAM records; RID-500 login with admin marker;
   `--lsa` completed and yielded two account records. This diagnostic alone
   does not prove the shipped CLI path.
2. Carry the produced `local_admin:<host>` capability into the next composed
   edge as an explicitly host-bound local-auth input. Let `LSA-DUMP` accept it
   only for that exact host, and retain the current standalone domain-admin
   route. A mismatched host must fail before a tool call.
3. Make LSA's independently authenticated recovered credential satisfy its
   declared `S_looted_creds` effect. Test a causal `PASS-THE-HASH → LSA-DUMP`
   route through the generic chain engine, including wrong-host and missing
   proof cases, with a synthetic domain unrelated to GOAD.
4. Run separate ordinary CLI commands in the owned lab using a private store:
   PTH proof, then LSA under the same host-bound credential. Independently
   score both unedited receipts and verify private output cleanup. Add the
   reviewed pair only after this passes.

The operator retains the recovered LSA credential only in the private store;
public receipts and the pair matrix carry no hash or password. This package
does not assert that every local-admin credential can read useful LSA secrets
on every host.
