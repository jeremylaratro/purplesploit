# IOC25 host-local handoff: SAM read to LSA read

`SAM-DUMP` already proves a recovered RID-500 hash through a separate local
administrator login. Its local-admin effect was a base capability, so the
chain engine could not carry its local auth scope to `LSA-DUMP` even though an
operator could select the stored recovered credential in a later CLI command.

## Executable steps and gates

1. Make the verified SAM local-admin product a typed credential with its exact
   issuing host. Declare the dynamic host-admin effect so the chain engine can
   use it. Keep the existing standalone SAM route.
2. Distinguish verified LSA credentials from SAM hashes with a capability-backed
   LSA state. Test a causal `SAM-DUMP → LSA-DUMP` path against a synthetic lab,
   including private hash threading and secret-free public reporting.
3. Ensure autopwn queues the SAM credential once and preserves distinct local
   credentials for different hosts; select an exact stored scope when hopping.
4. In the owned lab, run separate ordinary SAM and LSA CLI commands, select the
   recovered host-local hash for the second, verify a recovered LSA credential
   outside the executor, score both unedited receipts, and remove the private
   store. Add the reviewed IOC25 pair only on a proved score.
5. Run the wider validation and release-bundle suite plus GitHub CI before
   merging.

The starting account in this proof could already read the member SAM. This
review establishes credential interchangeability, not a privilege escalation.
