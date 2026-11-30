# IOC25 unconstrained delegation live proof — 30 Nov 2026

The ordinary `purplesploit-validate run UNCONSTRAINED-DELEG` CLI captured a
coerced DC's machine-account TGT and used it for a DCSync in the owned GOAD
Essos lab. The independent `ad-lab-harness` scorer returned **proved** (1/1,
recall 1.0, precision 1.0) against the reviewed proof-truth facet. The
unmodified final run used product code from this branch, with no research
instrumentation loaded into the CLI process.

## Fixture and execution

- A research-only fixture created a random computer account, set its
  unconstrained-delegation flag and RC4 key support, and registered `HOST/` and
  `CIFS/` SPNs for a random callback DNS name. LDAP readback verified all three
  properties. An A record pointed the callback to the local Kali listener, and
  a separate SMB login proved the temporary account key worked.
- The CLI received the service account's NT hash, the callback DNS name, the
  victim DC, and the local bind IP as explicit operator inputs. The selected
  coercion method was `petitpotam`. The run disabled credential collection for
  proof-only handling.
- The four receipt steps (`start_listener`, `coerce_trigger`, `tgt_capture`,
  `dcsync`) all passed. The terminal fact was `replication_dump`; the receipt
  had no errors and no AD mutation. The temporary ccache was gone after the
  run. Diagnostic capture on the preceding run showed `krbrelayx` receiving a
  connection from the DC and saving its `krbtgt` ticket; the final run repeated
  successfully without that diagnostic hook.
- Fixture teardown removed the DNS record and computer account, then verified
  both were absent. No temporary account credential was written to the report.

The bounded first attempt failed honestly with `unconstrained_no_tgt`. Its
diagnostics showed that the executor had sent Coercer `-hashes`, which printed
usage and never triggered authentication. The correction to `--hashes` made
the captured TGT and DCSync path work. A unit regression pins the installed
Coercer flag and rejects usage output as a successful trigger.

## Reviewable evidence

The research-only runner and redacted artifacts are under
`/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/unconstrained-deleg-live-20261130/`.
The final run is `ppud3e83d7/receipt.json` and `ppud3e83d7/status.json`;
`score-ppud3e83d7.json` is the independent harness result. The receipt SHA-256
is `f53bda7874aea03c57c350d5ee15c331bd23978476db556d2a590e7bdc637bda`;
the score SHA-256 is
`a09e79450007ff59a4dd4db8a7810e49ba7d20c69ab5d9c97143ce396e51f94a`.

This validates one controlled service key, SPN, coercion method, and DC in an
authorized lab. It does not certify every IOC25 pair, retention workflow, or
other target environment. Product runtime contains no GOAD identity, IP,
credential, or callback default; lab-specific setup stays in the research
fixture outside this repository.
