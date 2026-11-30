# ESC14 C/D user rename: ordinary CLI and independent readback

The owned lab used disposable source and target users. The source received a
temporary self GenericAll grant; the target received an existing issuer+subject
(C) or subject-only (D) mapping. The fixture temporarily configured a published
no-SID client-auth template to use the requestor's directory CN. These fixture
changes are outside the operator executor and were restored afterward.

The ordinary `purplesploit validate run` CLI completed C and D separately.
Each issued a certificate with the mapped subject, obtained the target TGT,
proved a ticket-backed SMB login, and verified exact source DN/CN/name restore.
An independent directory read confirmed the source GUID and original name,
the unchanged target mapping, and the original template flag and ACL. The
fixture removed both accounts, their grants, and the private store. Public
transcripts and receipts contained none of the fixture passwords.

One additional D run used `--retain-access`. The private store contained both
PFX and ccache. After the CLI exited and restored the source name, a separate
SMB process exported and used the stored ccache for a fresh target login. The
export and private store were then deleted. This shows retained access remains
usable after rollback. The harness currently has no truth facet for the two
new user-specific executor IDs; these runs are corroborated by directory
readback and the fresh authentication, not by a harness verdict.

An injected-runner regression additionally feeds each C/D user's real
executor-produced ticket into a fresh target-identity scan and the real
`DCSYNC` executor. It proves the generic two-hop handoff contract under
controlled inputs; a live C/D-to-DCSync chain remains to be demonstrated where
the lab supplies that path.

Evidence root: `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc14-user-subject-live-20261130/`.

| Scenario | Run | Receipt SHA-256 | External check SHA-256 |
| --- | --- | --- | --- |
| D, default cleanup | `run-zkdwit91` | `35895383256aa67c9fa988b5c44f0bf237be703c413a3fcfff3b02c437b901c0` | `c0eaeeddf0352f5088e75b92c621ea9dfe7fd21c8e97506548699b5ab1dc841b` |
| C, default cleanup | `run-mtr0267q` | `57470961831cf233cd3dc806d8aa213a725c9a22852d1093cf78d879af67dfeb` | `561de84a0c117dd0e02b68bc2aacd15482527a9ec0fc896c742011e3b73e4e51` |
| D, retained | `run-_hcmf_r3` | `e52339e05f35cd494f134e3102c60974614baf2b83a083d308358ec1bd9e20f7` | `16ea2a3cc49da60654e486b48e987c26a0eeab2717309bb9840dcec96c97915d` |

The route applies where source self-rename, enrollment, and weak target mapping
are actually permitted. It does not establish a live C/D-to-DCSync chain or
prove that every policy variant accepts weak mapping.
