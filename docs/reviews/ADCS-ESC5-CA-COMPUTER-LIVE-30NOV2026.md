# ESC5 CA computer: CLI, discovery, and ACL readback

The owned-lab fixture created disposable source and trustee users. An
administrator gave the source a temporary WriteDACL-only ACE on the computer
identified by the published CA DNS host. The operator executor itself read
the CA publication and found the exact computer by `dNSHostName`, class,
GUID, and domain DN. It did not rely on a constructed computer DN or on a
lab-specific host in product runtime.

The ordinary CLI default run added a GenericAll ACE for the trustee, read it
back, removed it, and verified absence. A separate administrator DACL read
found the source fixture ACE still present and the trustee ACE absent. The
`--retain-access` run left the trustee ACE present in the external read; the
fixture then removed both ACEs. A final directory read matched the original
computer security descriptor and confirmed both disposable users were gone.
The private store was removed, and known fixture passwords did not appear in
the public transcript or receipt.

A third run first used ordinary read-only `purplesploit validate discover`
with the CA DNS host and no CA-name selector. Its verdict for
`ADCS-ESC5-CA-COMPUTER` was `viable=true`, `unknown=false`. The subsequent
`run` command used the same default trustee and no CA-name selector, and
completed with verified rollback. Because the source had WriteDACL but no
GenericAll at discovery time, the proposed new ACE was genuinely absent.
This proves scan and execute for the observed single-CA host. An
injected-runner regression confirms that a retained host-bound control grant
can satisfy `GENERIC-ALL`'s typed control input for the same trustee; a live
RBCD successor and CA host compromise are not claimed here.

Evidence root: `/srv/share/dev/vulnerability_research/vuln-research/plan003-goad-workup-24NOV2026/validation/esc5-ca-computer-live-20261130/`.

| Run | Receipt SHA-256 | External check SHA-256 |
| --- | --- | --- |
| Default cleanup `run-xvry2j3l` | `4662c43e340a9efebc70c524b628ba6662baf3d3cf0a971b9617738981ef0201` | `f8adc4c5d5ad74c93c038817d1fcbca6e6cd9629388da8100f55e4e7773b4b5b` |
| Retained `run-xgtxjyz_` | `abf402a0e03253b5ae01b9bf6d386f85213189bc512c672ec07e15b3475de5b1` | `3e351e991db85b62f50c29c0d183d6a00fcebd5fb238795ec2e5c8b55015134c` |
| Discover then run `run-pooh2qmd` | `6823adf84bb75f992426b60f69d5e344a4abc4053c1ac6db781c86d18196f983` | `ecd2ee128795dfe6dd25ae85367766e225a23f455c145479fef50cd708bd5471` |

An earlier discovery fixture granted the source GenericAll, causing the
default proposed ACE to exist already. Its discovery result was therefore a
false positive for that default action and is excluded from this proof. The
read-only probe now checks that the selected trustee's GenericAll ACE is
absent; the corrected fixture above exercises that check.

ESC5 overall remains partial. This route proves CA computer ACL control in
the observed fixture; RPC/DCOM control and a downstream host access proof
remain separate work.
