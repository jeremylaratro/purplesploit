# ESC5 PKI object ACL proof

Select an object or container under Public Key Services in the forest
Configuration partition. Its DNS root can differ from the operator's account
domain. The engine reads its DACL, adds a temporary
GenericAll grant to an operator-selected trustee, verifies that grant, removes
it, and verifies removal. NTAuthCertificates is the default selector; use
`pki_object_dn` to check AIA, CDP, Enrollment Services, Certificate Templates,
or another object in that branch.

```sh
purplesploit validate run ADCS-ESC5 \
  --domain example.test --dc-ip 198.51.100.10 \
  --user operator --password '<private>' \
  --param 'pki_object_dn=CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test' \
  --param 'trustee=candidate' \
  --output ./validation-run --yes
```

The receipt is complete only when the new ACE was observed and its removal was
verified. A dirty rollback stops automatic composition. This path proves ACL
control of the selected PKI object; it does not itself issue a certificate or
change trust material. The CA server computer and RPC/DCOM paths are separate
ESC5 capabilities.
