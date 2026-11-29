# ESC13 ticket privilege and chaining

`purplesploit-validate run ADCS-ESC13` checks a published template's linked
group, confirms that the enrolling account lacks baseline admin access,
requests that account's certificate, and proves new ticket-backed admin access.
It destroys the issued certificate and ticket files and verifies their absence
before reporting a complete receipt.

The NT hash returned by PKINIT authenticates the original account without the
certificate's issuance-policy group. ESC13 therefore does not hand a new
identity to `autopwn`. The operator can run this technique for its standalone
privilege proof, while automatic chaining considers only capabilities that
survive the verified cleanup and can actually authorize the next hop.
