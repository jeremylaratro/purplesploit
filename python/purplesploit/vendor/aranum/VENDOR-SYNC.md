# VENDOR-SYNC — aranum (vendored under purplesploit)

Vendored copy of the **aranum** authorized-pentest toolkit, shipped inside the
purplesploit wheel so its scripts + data resolve identically from a source
checkout or an installed wheel.

| Field | Value |
|-------|-------|
| Upstream name | aranum |
| Upstream repo | `/srv/share/dev/aranum` (owner's repo; GitHub: `jeremylaratro/aranum`) |
| Upstream commit | `19beab776444f65debf4d675fbe2d8ac732adbf8` (branch `main`) |
| Upstream version | `0.34.0` (`VERSION`) |
| Vendored on | 03DEC2026 |
| License | Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0) — compatible with purplesploit's own CC BY-NC-SA 4.0 license |

## What is vendored (the dependency closure for the enabled capabilities)

```
purplesploit/vendor/aranum/
  VERSION                         # resolution anchor (manifest.py _tool_version)
  LICENSE                         # aranum's CC BY-NC-SA 4.0 NOTICE (retained verbatim)
  VENDOR-SYNC.md                  # this file
  aranumtoolkit/network/          # network-enum orchestrator (auto-enum.sh, manifest.py,
                                  #   nmap-parse.py, plan.py, report.py, local-enum.py, _lib.sh)
                                  #   + every service dispatcher (enum-*.sh) named in dispatchers.json
                                  #   + data: dispatchers.json, service-metadata.json, finding-kb.json,
                                  #     engagement-profiles.json, auth-scope-map.json
  standalones/linux/              # Linux privesc-enum standalones (.sh)
  standalones/windows/            # Windows privesc-enum standalones (.ps1/.bat)
  standalones/creds/              # non-obvious tree the network dispatchers pull
                                  #   (iterative-enum.sh -> default-creds-sweep.py / default-creds.json)
  standalones/jabber/             # non-obvious tree the network dispatchers pull
                                  #   (enum-jabber.sh / enum-xmpp.sh -> jabber-admin-api-probe.sh)
```

The vendor root reproduces aranum's **repo-root** shape exactly, because the
upstream scripts derive their roots relatively:

- `aranumtoolkit/network/manifest.py` → `Path(__file__).resolve().parents[2]` → vendor root.
- `aranumtoolkit/network/local-enum.py` → `parents[1]` of the network dir → vendor root,
  then `PROJECT_ROOT / "standalones" / {linux,windows} / ...`.
- `auto-enum.sh` → `$SCRIPT_DIR` (its own dir) for siblings; `enum-jabber.sh` →
  `$SCRIPT_DIR/../../standalones/jabber/...`.

All path/data resolution is reached through the SINGLE resolver in
`purplesploit/vendor/aranum/__init__.py` (`vendor_root()` / `resource()`), so the
"vendoring broke the harness via static paths" hazard is contained to one place.

## What is NOT vendored

The other upstream `standalones/*` trees (activemq, graphql, redis, smtp, tomcat,
ot, passwords, proxy) and the top-level `aranum.py` CLI, `CHANGELOG.md` (206 KB),
`docs/`, `wiki/`, `build/`, `outputs/`, and tests are **not** vendored — they are
outside the enabled capabilities' dependency closure. `manifest.py` reads
`VERSION` (present), so the absent `CHANGELOG.md` fallback is never needed.

## Local modifications

**None to the vendored files** — every file under this tree is a verbatim copy of
the upstream commit above (only filesystem permissions were normalized to be
world-readable for packaging; `report.py` was upstream `0600`). All purplesploit
integration lives OUTSIDE this tree, in `purplesploit/registry/adapters/aranum.py`
(the registry adapters) and the single resolver in this package's `__init__.py`.

## Capabilities registered from this tree (S5)

Only **two** capabilities are registered through the registry, both
enumeration/identification-only and secret-safe:

- `aranum/network-enum` — the `aranum run -i <nmap>` network-enum orchestrator
  (findings-by-reference; deep hybrid-discover execution is a later sprint).
- `aranum/privesc-enum` — single-host privesc enumeration over `nxc ssh`/`nxc
  winrm`, base64-shipped, nonce-framed, running only an **audited read-only
  subset** of the standalones (LOCAL-PRIVESC round-1 #2).

The exploitation standalones that happen to live in the vendored `jabber` tree
(e.g. `openfire-cve-2023-32315.py`) are **inert package data** here: no adapter
runs them and no capability registers them. S5 scope is enum/identify only.

## Re-sync procedure

1. `git -C /srv/share/dev/aranum log -1 --format=%H` → record the new commit here.
2. Re-copy `aranumtoolkit/network/`, `standalones/{linux,windows,creds,jabber}/`,
   `VERSION`, `LICENSE` (exclude `__pycache__`/`*.pyc`); normalize perms world-readable.
3. Re-run the wheel-safety gate (`tests/unit/registry/test_aranum_wheel_safety.py`
   + the manual build+install+resolve gate in that test's module docstring).
4. If the Linux/Windows read-only subset changed, re-audit for write ops and
   update the allowlist + its test in `test_aranum_adapter.py`.
