# IOC25 GPO-ABUSE recipe correction and linked-client proof

Status: executor and ordinary CLI linked-client lab proof complete; the full
IOC25 matrix remains open. The [live review](../reviews/IOC25-GPO-LIVE-30NOV2026.md)
records the successful SYSTEM marker and independent cleanup score. A read-only [lab preflight](../reviews/IOC25-GPO-READONLY-PREFLIGHT-30NOV2026.md)
found no scheduled-task baseline on the three existing policies. The corrected
executor handles that absent baseline, advances both policy versions, maintains
the sorted client-side extension list, and verifies client task cleanup.

The first slices rejected an absent task baseline and require matching LDAP and
SYSVOL versions before any write. The existing-task-file path now registers
the Scheduled Tasks extension, advances the computer half of both policy
versions, reads back both, and restores the original task and extension while
advancing both versions again on rollback. Focused tests cover mismatches,
failed writes, rollback dirtiness, and preservation of the user version half.
A deletion-capable adapter now removes a newly created task file and preference
directories, and the linked-client proof succeeded. A run
without a linked-client marker now reports incomplete rather than treating a
successful file write as execution proof. Since the proof task is removed,
GPO-ABUSE no longer advertises a reusable chain capability.

## Executable pieces

1. Read the target GPO's AD `versionNumber`, SYSVOL `gpt.ini`, scheduled task
   file, link scope, and ACL without making changes. Refuse a version mismatch
   or unreadable baseline before any write. Use a disposable GPO or a tightly
   scoped existing link for the live fixture.
2. Build a schema-conformant `ImmediateTaskV2` preference item using the
   documented class ID. Validate the XML structure locally.
3. Preserve and update `gPCMachineExtensionNames` for the scheduled-task
   preference extension, with a readback and later restoration. Write/read
   back the task, then advance the **computer** version part of both
   the AD object and `gpt.ini` by one. Keep the unrelated user part intact.
   Confirm both new values and the exact task bytes before polling a linked
   host. If an intermediate write fails, invoke rollback before returning.
4. Restore the original scheduled task bytes (or remove the newly created
   file), advance both versions again so clients discard the task, and verify
   the task's absence plus version agreement. Check the marker file is absent
   or removed on the linked host. An unverified cleanup halts composition.
5. Run the ordinary CLI against the owned fixture, score the receipt against
   a reviewed proof-truth entry, independently inspect the linked client, and
   document the exact remaining policy side effects.

Decision tree: if either baseline version cannot be read or does not match,
stop before mutation; if the task baseline is absent, use a deletion-capable
rollback adapter or stop; if any write/readback fails, drain the registered
cleanup obligation; if rollback cannot be independently verified, report
dirty and halt. No lab name, address, credential, or GUID enters runtime.

The executor and ordinary CLI routes have live proof with independently scored
cleanup. GPO-ABUSE remains a terminal proof node with no reusable capability.

Protocol references: [MS-GPOL version update](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/70fd86b1-926a-4dcf-9ce7-6f9d2149c20d),
[MS-GPOL file version update](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/59bb540a-64f4-4c52-9c55-5ca2fd2c0270),
the [MS-GPPREF scheduled task example](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/850b333b-9336-496a-bf93-a20f33748454),
and [MS-GPPREF extension assignment](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/a00e597a-cd21-4a97-9277-f53fae251acf).
