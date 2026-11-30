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

By default, the receipt is complete only when the new ACE was observed and its
removal was verified. A dirty rollback stops automatic composition. This path proves ACL
control of the selected PKI object; it does not itself issue a certificate or
change trust material. The [CA computer route](ADCS-ESC5-CA-COMPUTER-OPERATOR.md)
is a separate module; RPC/DCOM control remains an ESC5 gap.

Add `--retain-access` when the grant should remain after proof. The receipt
then reports `retained=true` and identifies the object and trustee. If the
trustee is the current operator account and fresh password or hash credentials
are available, `autopwn` can rescan under that identity after retaining the
grant. A grant to another account remains available for that account's later
manual or credential-backed use. The operator must explicitly remove retained
grants when finished; default runs still perform verified cleanup.

For an automatic rescan under the same operator identity, fence the LDAP/DC
endpoint and bind the PKI object explicitly:

```sh
purplesploit validate autopwn \
  --domain example.test --dc-ip 198.51.100.10 \
  --user operator --password '<private>' \
  --scope 198.51.100.10 \
  --param 'ADCS-ESC5.pki_object_dn=CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test' \
  --param 'ADCS-ESC5.trustee=operator' \
  --output ./validation-run --execute --dangerous --yes --retain-access
```

The automatic loop resumes this identity only after the retained grant is
proved and only when fresh password or hash authentication can see the new
rights. A cached ticket does not refresh its existing authorization data.
