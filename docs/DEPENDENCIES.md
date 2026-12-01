# purplesploit dependencies (living document)

**Keep this current.** When a technique starts invoking a new Python library or a new
subprocess tool, add it here in the same change, and make its absence report
`missing_dependency:<name>` (never a false "unreachable"/"tool_failed").
Last updated: 30NOV2026.

## Runtime model

purplesploit is **manually installed into Kali** (`pip install -e .` / the built wheel),
alongside the non-Kali-default tools. Kali already ships most of the subprocess toolchain
(`nxc`, `certipy-ad`, `bloodyAD`, impacket console scripts, `hashcat`, `john`, `smbclient`).
On a non-Kali host, `scripts/install-ad-toolchain.sh` provisions the same tools (and a
`certipy-ad` name — see below).

## 1. Python packages (pip)

### Core (`[project.dependencies]`) — installed by a plain `pip install`
| Package | Why |
| --- | --- |
| `impacket>=0.11.0` | In-process SMB/Kerberos/secretsdump engine; also provides the `impacket-*` console scripts. Flexible on `pyasn1` (resolves a patched 0.6.x). |
| `dnspython>=2.8.0` | DNS / KDC resolution (`netresolve`). |
| `cryptography>=41`, `pyyaml`, `click`, `jsonschema`, `requests`, `httpx`, `rich`, `textual`, `pandas`, `matplotlib`, `seaborn`, `weasyprint`, `python-docx`, `openpyxl`, `fastapi`, `uvicorn`, `sqlalchemy`, `pydantic`, … | Framework, API, TUI, reporting. |

> **Not core, by design:** `certipy-ad` is **not** a pip dependency. Its wheel hard-pins the
> vulnerable `pyasn1==0.4.8` (12 advisories), and the tool invokes `certipy-ad` as a
> *subprocess* — so it belongs on PATH, not in our dependency tree. See §2.

### Extras
| Extra | Packages | Why |
| --- | --- | --- |
| `nfs` | `pyNfsClient==0.1.5` | NFS SHARE-LOOT (in-process NFSv3 reader). Absent → `missing_dependency:pyNfsClient`. |
| `ai` | `openai`, `anthropic` | Optional AI assist. |
| `dev` | `pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`, `build`, … | Test/lint/audit/build gates. |

Named Python libs whose absence is surfaced by name: `impacket`, `pyNfsClient`, `certipy`,
`ldap3`, `pyasn1`, `dns`/`dnspython`, `yaml`, `click`
(`executors/base.py:_NAMEABLE_PY_DEPS`). Anything else → bare `missing_dependency`.

## 2. Subprocess tools (on PATH — Kali / install-ad-toolchain.sh)

These are invoked as external commands. Absence (ENOENT) is captured as a non-secret
`missing_dependency:<tool>` (via `RunResult.missing_tool`; wired through
`first_successful` into the rbcd / roast / generic_all receipts — remaining direct-
RunResult executors are backlog **OP-1c**).

| Tool (invoked as) | Used by (technique family) | Kali package | Non-Kali (installer) |
| --- | --- | --- | --- |
| `nxc` (NetExec) | credential discovery, LAPS/GPP, LDAP checks, SAM/LSA, shares, relay-list | `netexec` | pipx/pip `netexec` |
| `certipy-ad` | all ADCS ESC techniques, CA info/inventory | `certipy-ad` | AD-Certipy pip installs `certipy`; installer adds a `certipy-ad` shim → `certipy` |
| `bloodyAD` | object-control writes (ADD-MEMBER, WRITE-DACL/OWNER, SHADOW-CREDS, RBCD, FORCE-CHANGE-PASSWORD) | `bloodyad` | pip `bloodyAD` |
| `impacket-GetUserSPNs`, `-GetNPUsers`, `-secretsdump`, `-ntlmrelayx`, `-rbcd`, `-ticketer`, `-addcomputer`, `-dacledit`, `-owneredit`, `-lookupsid`, `-smbclient`, `-dpapi`, `-getST`, `-GetLAPSPassword` | KERBEROAST, ASREP, RBCD, relay, ticket forging, NTDS/SAM/LSA/DPAPI dumps, S4U, LAPS | `impacket-scripts` | **the pip `impacket` wheel ships 0 console scripts** — it installs the examples as `<Name>.py`. `install-ad-toolchain.sh` shims each `impacket-<Name>` → the installed `<Name>.py` (measured 30NOV2026: all 14 required). |
| `hashcat`, `john` | KERBEROAST / ASREP / TARGETED-KERBEROAST offline cracking | `hashcat`, `john` + `/usr/share/wordlists/rockyou.txt` | distro/pip; hashcat needs working OpenCL (GPU or a CPU ICD) — on a headless host `john` is the reliable CPU fallback. Crack success is also wordlist-dependent. |
| `smbclient`, `rpcclient` | SMB share/RPC enumeration | `smbclient` (samba-client) | distro |
| `nmap` | host/service discovery (nmap ingest) | `nmap` | distro |
| `bloodhound-python` | BloodHound collection/ingest | `bloodhound.py` | pip `bloodhound` |

> **certipy command name.** On Kali the binary is `certipy-ad`; the AD-Certipy pip wheel
> installs `certipy`. The code calls `certipy-ad`. We do **not** alias in-code (an unrelated
> PyPI `certipy` exists, so silently running whatever is named `certipy` could run the wrong
> tool). Instead the environment must provide `certipy-ad`: Kali already does;
> `install-ad-toolchain.sh` creates a `certipy-ad` → `certipy` shim pointing at the installed
> AD-Certipy.

## 3. How absence is reported (operator contract)

- Missing Python lib → `missing_dependency:<module>` at the import boundary
  (`classify_missing_dependency`).
- Missing subprocess binary → `missing_dependency:<tool>` (`missing_tool` / fallback sentinel).
- A missing `cwd` or other non-binary ENOENT is **not** a missing dependency.
- Credential-store failures → a fixed non-secret `reason` (see `cli._CRED_REASONS`).

## Known upstream tool bugs on a non-Kali / Python-3.11 host (patch or pin)

Found during live GOAD validation (01DEC2026). Kali's packaged builds are usually unaffected; a pip
venv on Python 3.11 needs these. Apply after installing the toolchain:

1. **certipy-ad 4.8.2 `shadow.py` — Python 3.12-only f-string** crashes `certipy shadow auto`
   (breaks SHADOW-CREDS, GENERIC-ALL): line ~461 nests a double-quote inside a double-quoted
   f-string. Patch:
   `sed -i "s/{key_credential_device_id or \"Unknown\"}/{key_credential_device_id or 'Unknown'}/" \`
   `  "$(python -c 'import certipy.commands.shadow as m;print(m.__file__)')"`
   (or pin a certipy-ad build without the bug).
2. **impacket `getST.py` — byte-reprs in the saved ccache filename** (`Administrator@b'cifs'_...ccache`)
   make the ccache unusable (breaks CONSTRAINED-DELEG-PT / RBCD ticket re-use). Immediately before
   `ccache.saveFile(self.__saveFileName + '.ccache')`, sanitize:
   `self.__saveFileName = re.sub(r"b'([^']*)'", r"\1", str(self.__saveFileName))`.

## Operator host must resolve AD FQDNs (ticket-backed access)
Kerberos ticket re-use (ADCS, CONSTRAINED-DELEG-PT, RBCD) connects to the SPN host by name. The
operator host needs the target FQDNs resolvable (AD DNS in `/etc/resolv.conf`, or `/etc/hosts`
entries). Without it, `nxc --use-kcache` / impacket can't connect even with a valid ticket (impacket
tools accept `-target-ip` to connect by IP while keeping the Kerberos name).
