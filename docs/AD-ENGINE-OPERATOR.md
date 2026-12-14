# AD analysis engine — operator guide

The AD analysis engine ingests the common AD-collection outputs into one canonical attack graph,
finds escalation paths from principals you control to high-value targets, and recommends
playbooks. It is read-only/offline except where you choose to execute a technique.

## 0. Quick start — `ad-auto` (one command)

To analyze a BloodHound dump in one step and get a self-contained HTML report:

```
purplesploit-cli ad-auto <bloodhound.zip | dir | *.json> [-o OUT_DIR]
```

With no `--owned` it analyzes from **all principals** to every high-value target (and prints a note
that `--owned <SID|name>` focuses the analysis and is usually more useful); `--owned` / `--target`
(both repeatable) scope the start-set and targets. It writes `<name>-report.html` — one offline file
with the attack graph, ranked escalation paths, a per-step `registry run` command, and a
plain-English "why this works" per step — plus `graph.json`, `paths.json`, and `playbooks.json`. The
sections below describe the underlying `ad-ingest` + manual flow and how to run a recommended step.

## 1. Produce the source data

Any subset of these four sources works; more sources = a richer graph.

| Source | How to produce it | What it contributes |
| --- | --- | --- |
| **BloodHound** (CE or legacy) | SharpHound / `bloodhound-python`; keep the collector **zip** or its extracted dir | principals, group membership, sessions, local-admin, trusts, and ACL rights — the richest identity/ACL layer |
| **ldapdomaindump** | `ldapdomaindump -o <dir> <dc>` → `domain_users.json` / `domain_groups.json` / `domain_computers.json` | object corroboration + UAC-derived flags (AS-REP, delegation) + membership |
| **bloodyAD** | `bloodyAD ... --json get object '<dn>'` (JSON objects) **or** `bloodyAD ... get writable --bh` (a BloodHound-compatible zip) | writable-object / object facts; the `--bh` zip routes through the BloodHound importer |
| **aranum** | an aranum network-enum run directory (contains `inventory.json`/`findings.json`) | host/service **overlay** — SMB signing, LDAP/LDAPS, ADCS web enrollment, MSSQL, Kerberos, WebClient — attached to the matching computer |

The same machine/principal from different sources is joined by a canonical SID→FQDN→IP index, so
aranum host facts attach to the BloodHound/ldapdomaindump computer rather than a duplicate.

## 2. Ingest + analyze

```
purplesploit-cli ad-ingest \
    --bloodhound <zip|dir> --ldapdomaindump <dir> --bloodyad <json|zip> --aranum <run-dir> \
    --controlled '<SID or name>' [--controlled '<more>' ...] [--target '<SID or name>' ...] \
    -o graph.json --escalations paths.json --playbooks playbooks.json [--json]
```

- `--controlled` marks a principal you own / hold credentials for — the **only** valid start for
  the escalation search. Prefer a SID (a bare name matches every principal with that name, which
  across domains can seed an account you do not actually control).
- `--target` adds an explicit high-value target; otherwise targets are auto-classified (Tier-0 by
  RID/group name, admincount, DCs, CAs).
- `-o` writes the graph JSON (for the attack-path page), `--escalations` the ranked paths, and
  `--playbooks` the recommended playbooks (for the playbook page). All outputs are secret-redacted.
- Escalation analysis runs only when `--controlled` or `--target` is given.

## 3. View it

Start the web portal (`purplesploit-web`), then open from the dashboard sidebar or directly:

- **`/static/ad-attack-paths.html`** — the attack-path graph. Click *Load file* and load
  `graph.json` (it carries the owned/target classification for colouring); the page also reads the
  escalation paths if present. Owned nodes are green, high-value targets red, on-path nodes
  highlighted. Selecting a path lists its steps.
- **`/static/ad-playbooks.html`** — the playbook **viewer/editor**. Load `playbooks.json`, or
  create/edit a playbook in the page. For each step it shows the exact per-step command to run.

## 4. Reading the output

- **Classification:** `controlled` (you own it) · `high_value` (Tier-0 / sensitive) ·
  `operator_target` (you named it). A controlled node is never also treated as a target.
- **Step automation:** `automatable` (a registered technique + bound inputs) · `manual_actionable`
  (a valid step with no module, or unbound inputs) · `advisory` (relationship shown, exploitability
  not asserted) · `structural` (group/SID-history propagation, zero exploit cost).
- **`terminal_compromised`:** `true` = the path ends in a real takeover; `false` = a **control**
  finding (e.g. `WriteDacl`/`Owns` — you can modify the object but a follow-on grant+takeover is
  still required). A control path is a finding, not a completed compromise.

## 5. Running a step

The pages do **not** execute from the browser. To run a recommended `automatable` step, use the
shared registry runner (same backend, broker-gated):

```
purplesploit-cli registry run <capability_id> --target '<target>' \
    --domain <d> --dc-ip <ip> --as-cred <selector> [--allow-destructive]
```

`run_playbook` (Python API, `purplesploit.validation.ad_playbook`) can drive a whole playbook
through the `ExecutionBroker`, one fresh gated call per step — it runs nothing unless you pass
`execute=True` **and** the step's index in `confirmed_steps`, and only for registered
`automatable` steps. Note: steps you hand-edit in the page carry a self-declared `automation`
field that is not independently verified until the broker gates the actual run.

## 6. Known limitations (v8.7.1)

- The attack-path and playbook pages are a **viewer/editor + run-command generator**, not a
  browser executor (no live `/ad/*` endpoints yet; execution is via `registry run` / the Python
  API above).
- **Control-only rights** (`WriteDacl`/`WriteOwner`/`Owns`) are reported as findings but are not
  yet traversed via a follow-on self-grant, so a path that depends on one may show as a `control`
  finding rather than a full chain.
- **Delegation and SID-history** ingestion shipped in v8.8.0 (constrained/RBCD delegation,
  SID-history with correct authorization-vs-key traversal). **ADCS/ESC** and **node-fact
  Kerberoast/ASREP** are not yet part of the escalation catalog. See
  `docs/reviews/AD-ENGINE-CLAUDE-AUDIT-13DEC2026.md` for the full backlog and status.

Secrets (LAPS/gMSA/hashes/Kerberos keys/cert keys) are redacted at ingestion and never written to
the graph, the output files, or the pages.
