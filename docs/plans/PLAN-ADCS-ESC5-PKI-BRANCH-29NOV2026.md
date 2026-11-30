# ESC5 Public Key Services object coverage

## Operator outcome

`purplesploit validate run ADCS-ESC5` accepts a selected object or container
inside the forest Configuration partition's Public Key Services branch. It proves a new
GenericAll ACE by independent DACL readback and removes that exact grant before
reporting a complete standalone run. NTAuthCertificates remains the default.

## Executable pieces

1. **Selector.** Accept the Public Key Services container and descendant CN
   objects in a Configuration naming context. Reject a malformed DN or an
   object outside that branch. The directory read confirms the selected object
   exists on the configured DC; the forest root can differ from the operator's
   account domain. Do not infer CA server or RPC/DCOM control from this selector.
2. **Proof.** Require an independent baseline DACL read, explicit operator
   write control, and absence of the proposed trustee's GenericAll ACE. Add
   that ACE, independently read it back, then remove it and verify absence.
3. **Success gate.** A standalone default run is complete only after verified
   removal. With explicit `--retain-access`, keep only a positively read-back
   grant and mark it retained. A composed chain may defer cleanup under the
   existing teardown obligation; retention and deferred cleanup cannot combine.
4. **Operator and lab check.** Test representative AIA, CDP, Enrollment
   Services, and Certificate Templates DNs. Exercise one additional existing
   Public Key Services object in the owned lab with temporary ACL rights;
   verify both proof and restoration. Do not change certificate contents.
5. **Retained handoff.** Emit the target-bound ControlGrant for a retained
   path. A fresh credential for the same trustee may trigger an automatic
   rescan; an unrelated trustee must not refresh the current identity. Prove
   intentional retention before fixture cleanup in the owned lab.

## Limits

This covers the directory PKI object ACL primitive. A CA server computer
object, RPC/DCOM service, and downstream trust or certificate changes are
separate paths. Existing ACL checks recognize explicit rights in the selected
object's DACL; effective rights via group nesting are not inferred.

Sources: [SpecterOps ESC5 research](https://specterops.io/blog/2021/06/17/certified-pre-owned/),
[Microsoft Public Key Services object map](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/monitor-ad-cs-health-enterprise-pki).
