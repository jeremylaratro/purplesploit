# IOC25 host-admin handoff: pass the hash to SAM read

`PASS-THE-HASH` proves local admin on a selected member but the generic chain
engine cannot route that dynamic host state into `SAM-DUMP` because SAM's chain
preconditions declare only starting credentials. The ordinary CLI already
accepts a stored host-local credential; the missing piece is a causal chain
contract and reviewed operator evidence.

## Executable steps and gates

1. Add the exact `local_admin:<host>` precondition for the selected SAM member.
   Preserve SAM's standalone starting-credential route. Reject a host-mismatched
   local credential before any external call.
2. Establish `S_looted_creds` only when SAM's recovered RID-500 hash also made
   a separate successful local admin login. Test the generic two-edge chain,
   wrong-host failure, and public secret redaction with synthetic lab names.
3. In the owned lab, run ordinary `PASS-THE-HASH` and `SAM-DUMP` CLI commands
   separately under the retained host-local hash. Verify the SAM result with an
   additional independent SMB login, score both unedited receipts, and remove
   the private store.
4. Add the reviewed IOC25 pair and operator guide only if all prior gates pass.
   Run the wider validation suite and GitHub CI before merging.

The proof is conditional on local admin rights and a SAM-readable member. It
makes no claim about a host where these conditions do not hold.
