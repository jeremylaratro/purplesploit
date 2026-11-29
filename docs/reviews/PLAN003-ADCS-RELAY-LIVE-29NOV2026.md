# PLAN-003 ADCS relay live review — 29 Nov 2026

ESC8 and ESC11 were executed against the owned GOAD ESSOS CA on `braavos.essos.local` with `meereen` as the coerced DC and an explicit local SMB callback at `192.168.56.1`. Both executions issued a `DomainController` certificate, used it for PKINIT, and verified destruction of the resulting PFX and ticket cache. The independent ad-lab-harness scorer marked each receipt `proved`. This closes the two relay-front recipes left unverified by the earlier ADCS A1–A4 work.

The live run exposed three implementation gaps. The default victim was the CA host, even though the `DomainController` template requires a DC; the default callback pointed to the target DC rather than the local interface; and the background listener inherited a short-lived caller's stdin and exited when it closed. ESC11 also omitted `--template`, so its first RPC request used Impacket's default template and was denied. The executor now recommends the configured DC, resolves the routed local callback, keeps the listener's stdin open until stop, restricts the listener to SMB, and passes the chosen template on both transports.

Kali's installed Impacket 0.13.1 could relay the DC authentication but failed CSR creation with `pyOpenSSL` 26.4.0. The successful proof used an isolated Impacket 0.14 development build. The operator manual records this toolchain requirement. The successful run did not depend on a preloaded certificate or ticket; both were produced and cleaned up during the run. CA issuance records remain and the receipts advise credential rotation.

The public receipts and scores are at `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/adcs-relay-live-20261129/`. Their hashes are recorded in the corresponding harness record. A credential-value scan found no password in the evidence tree and no `.pfx` or `.ccache` remained.

This proof covers the observed ESC8 and ESC11 paths on `srv03`. It does not prove relayability of every CA or every coercion method.
