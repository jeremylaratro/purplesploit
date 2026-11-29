# ADCS inventory operator slice — 29 Nov 2026

## Decision tree

1. If the operator supplies a domain, DC, and credential, run one read-only
   `certipy-ad find -stdout` against that DC. Otherwise stop before any tool.
2. If the tool fails, times out, or omits the CA and template section headers,
   return `inconclusive`. Never turn an empty or partial response into a
   successful inventory.
3. On a complete read, normalize CA names, DNS hosts, template names, issuing
   CAs, and explicit ESC markers. Keep raw tool output and credentials out of
   the saved JSON. A zero-CA result is an observed empty inventory.
4. Expose this as `purplesploit-validate adcs-inventory`, with the existing
   credential-store re-scope option. Save one machine-readable JSON artifact
   and print the same result for an operator.
5. Map the exact Certipy `find` item only after a live operator invocation and
   tests establish the command, parser, and result semantics. Alternative
   Certify, certutil, and ldeep spellings remain open.

## Unverified assumptions

- Certipy's current stdout headings and field labels are stable enough for a
  bounded parser. Unit fixtures cover missing headings, duplicate names,
  failed commands, and malicious-looking values; the live owned lab confirms
  current output spelling.
- A CA/template inventory is discovery evidence, not an exploit proof. It
  belongs in a read-only operator artifact and must not be scored as a DA hop.

## Gates

- No runtime domain, host, account, CA, or template literal from the lab.
- Operator can run the command and inspect a useful CA/template summary without
  driving the engine through Python.
- The saved artifact has no known lab password, hash, key material, or raw
  Certipy transcript; failures stay `inconclusive`.
- Local tests, quality checks, live CLI observation, PR CI, and main merge.
