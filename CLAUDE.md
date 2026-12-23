# Project conventions

## Git authorship policy (enforced)

This repo must never contain Claude attribution. All commits and PR bodies are
authored by the human who ran the session, not by Claude.

**Required for every commit and PR you create in this repo:**

- Author and committer must be `jeremylaratro <62393443+jeremylaratro@users.noreply.github.com>`.
  Local git is already configured this way; do not change it.
- Commit messages must NOT contain any of:
  - `https://claude.ai/code/session_...` (the session link Claude Code adds by default)
  - `Co-Authored-By: Claude ...`
  - `Generated with ...Claude...`
  - The robot emoji + `Generated with` phrasing
- PR titles, descriptions, comments, and review bodies are subject to the same rule.

`.claude/settings.json` sets `attribution.commit = ""` and `attribution.pr = ""`,
which disables Claude Code's built-in trailer/PR-body attribution. Do not
re-enable it. Do not paste those strings in by hand either.

## Enforcement

Three layers, all already wired up:

1. **Claude Code PreToolUse hook** (`.claude/settings.json`) — blocks any
   `Bash` tool call whose command contains one of the banned patterns. Any
   `git commit -m ...` or `gh pr ...` that includes a session link or Claude
   co-author line is rejected before it runs.
2. **git `commit-msg` hook** (`.githooks/commit-msg`) — rejects matching
   commit messages even if a commit is made outside Claude Code. Activated via
   `git config core.hooksPath .githooks` (already set locally; new clones must
   run this once).
3. **This file** — read at session start so Claude follows the policy
   proactively rather than waiting to be blocked.

If a hook blocks you, strip the offending line(s) from the message and retry.
Do not bypass with `--no-verify`.

## Setup for a fresh clone

```
git config user.name jeremylaratro
git config user.email 62393443+jeremylaratro@users.noreply.github.com
git config commit.gpgsign false
git config core.hooksPath .githooks
```

## Delivery standard (mandatory)

<!-- delivery-standard:begin (v3, shared text: change it in RepoTemplate first, then copy) -->
These are the owner's standing rules. Where another rule in this repository about models, git, plans or
testing disagrees, these win, unless the bindings table names it as an owner-approved exception.

### Orchestrate and dispatch by tier

The main session is the orchestrator. It splits the work, dispatches subagents, checks what comes back,
integrates it and owns the result. Give every subagent a model that fits the difficulty of its task:

| Tier | Use it for | Claude | Codex |
|------|-----------|--------|-------|
| **Top**: most expensive, use rarely | The hardest and most technical reasoning: whole-codebase direction, deep architecture, problems the middle tier could not solve | Fable. For cyber work: Mythos | Astra |
| **Middle**: the default for thinking | Most reasoning and complex work: plans, reviews, design, difficult implementation | Opus 5.6, including cyber work | Sol 6.1 or 6.2. For cyber work: Sol 6 with Daybreak enabled |
| **Floor**: cheapest | Straightforward work with low or medium reasoning: coding an approved plan, mechanical edits, bulk reading, changelog and docs | Sonnet 5.6 | Terra 6.1 or 6.2 |

- **Choose by difficulty, then by provider.** Start at the lowest tier that can do the task. Move up when
  it fails for lack of reasoning, not for lack of context. Do small jobs inline: a dispatch costs more
  than a few tool calls.
- **Use both providers.** Hand bounded work to the other one to preserve usage, and to get a different
  view of plans, implementations and findings. A review comes from the model family that did not write
  the work. The `codex-interop` skill has the launcher and the split patterns; `llm-bridge` covers other
  CLIs.
- **Brief completely.** State the goal, what to read, what is already known, the limits, the deliverable
  and how it will be accepted. Give a reviewer the artifact, not your opinion of it. Never put secrets in
  a prompt.
- **One writer per working tree.** Reviewers run read-only. Peers do not commit; the orchestrator does.
- **Treat returned work as a claim.** Check it against the code or a command before relying on it. An
  empty answer means the job did not run, even if it exited 0.
- If a provider or model is unavailable, use the same tier on the other provider and say so.
- Skills, agents and hooks from llm-utilities are installed for the user. Use them by name; never copy
  them into a repository.
- **Each project keeps a small library of its own agents and skills**, for recurring work that needs
  knowledge of that project. The `project-library` skill builds it: define the needs, research, author,
  review, finalize. Build it once the project has real code, and review it at the end of a run.

### Finish one item before starting the next

Execute, commit, open a PR, merge it, delete the branch and its worktree. Then start the next item.

- `origin/main` is the truth. Start every branch from a fresh `origin/main`, and confirm the change is
  there after merging. Bring the primary checkout up to date with a fast-forward.
- Do not let branches, worktrees or open PRs stack up. When a run ends, none of its own remain, local or
  remote.
- Before adding a worktree, count the linked ones (`git worktree list`). At 8 or more, first finish and
  remove your own completed ones. At 20, do not add another: report the list to the owner.
- Clean up only what this session created. Look before deleting, and leave other sessions' work alone.

### Defer testing to the end of the run

A **run** is everything the owner asked for in one go: steps a to f of a plan, or versions 2.1 to 2.9.

- **During the run**, use only highly targeted, narrow unit tests of the behavior that just changed. They
  must pass before a merge.
- **Everything broader waits until the last item is complete**: after step f, or after 2.9. That covers
  general unit testing, large or long suites, and release gates. Anything over 5 minutes always counts as
  long. Do not run it per push, per plan or per version.
- Testing and gates stay under about 10% of active development time. If they go over, cut or narrow them.
- **To finish the run**, the orchestrator runs the full suite and release gates on the merged `main`,
  fixes failures as new items, and repeats until they pass. The run is not done before that.
- Report a suite that has not run as not run. A version tagged mid-run is recorded as "quick checks only".

### Plan by version, not by date

- Name roadmaps and plans for the version they deliver: `v2.1.0-<slug>.md`. Dates go inside the file.
- Keep one roadmap. Regularly list all planned and underway work, give each item a patch, minor or major
  version, and order, dispatch and execute from that list. The `recalibration` skill does this pass.
  Update the roadmap in the PR that changes an item's state.
- Existing date-named files keep their names, so links still work. New ones use versions.

### Plan and review

- Work of medium complexity or higher needs a written plan before code. Small, local fixes do not.
- The other model family reviews the plan.
- **Keep every review tight and efficient**, for plans and code alike. Name what is in scope, ask only for
  problems that matter there, and prefer the simplest fix. A second round checks the fixes; it does not
  start over.
- **Two rounds of review and fix are the normal limit.** What happens next depends on what is still open:

| Open after round 2 | Do this |
|--------------------|---------|
| Nothing, or only medium or lower issues | Record each one in the living planning-deficiencies document with its severity, target version and disposition, then go ahead |
| High or critical issues in both rounds | The scope was too narrow. Widen it to the full mechanism, fix the cause, and run **one** more round |
| High or critical issues again, after the widened round | Stop reviewing. Leave that part unbuilt, bring it to the owner for manual review, and continue with work it does not affect |

- High or critical means it would break the goal, lose data, do something irreversible, or cause a security
  exposure that is real for this project's threat posture.
- If only round 2 found a high or critical issue, fix it and check that fix directly, without another
  review round. If it does not hold, treat it as the second row.
- Where an owner-approved exception sets a smaller limit, the same table applies once that limit is used up.
- **Audit planning-deficiencies at the end of the run**: fix, schedule or close every entry.

### Match security effort to the threat posture

Each project states its posture in its threat model (see the bindings). Plans and reviews follow it.

- **A. Development:** weight the work heavily toward functionality, efficiency and effectiveness.
- **B. Internal networks and trusted environments only:** never over-engineer security. It must not hamper
  or slow the work.
- **C. Public-facing**, such as app store apps and public websites: consider the proper risks and the
  security they call for in context.

Do not build controls for a public application into a tool that never leaves a trusted network. A finding
that depends on an attacker the threat model rules out is not a finding.

### Keep documentation and the dashboard current

- README, help and usage docs change in the same PR as the behavior they describe.
- Audit documentation regularly, at least at the end of a run: update it, or move it to an archive.
- Projects of medium size or larger keep a knowledge graph (`graphify` skill). Query it before broad
  searches, and rebuild it after structural changes.
- The **decision dashboard** holds questions for the owner, the version roadmap, and graphs of the
  project's core logic and mechanisms for review. Post a question there instead of guessing, continue with
  work it does not affect, and read the answers before starting anything that depends on them.
- These rules come from RepoTemplate. The project's `template-sync` skill brings in updates without
  overwriting project-specific instructions.
<!-- delivery-standard:end -->

### Bindings for this repository

| Rule | Here |
|------|------|
| Roadmap | `docs/plans/ROADMAP-validation-automation-tranches-24NOV2026.md` (technique tranches) and `docs/PURPLESPLOIT_IMPLEMENTATION_ROADMAP-26OCT2026.md` (capability program). Neither assigns versions yet: merge them into one version-ordered roadmap at the next planning pass. The dashboard's `roadmap` shows the releases |
| Plans | `docs/plans/vX.Y.Z-<slug>.md` |
| Plan review | `codex-interop` or `llm-bridge`, one-shot and read-only; append the review to the plan or save it in `docs/reviews/` |
| Planning deficiencies | `docs/planning-deficiencies.md`. `docs/PLAN-003-OPS-DEFERRED-LOG-16NOV2026.md` keeps the PLAN-003 entries |
| Quick tests / full suite | From `python/`: `python -B -m pytest <files for the change>` / `python -m pytest tests` and the release certification in `docs/RELEASE_CHECKLIST.md` |
| Dashboard | `scripts/decision-dashboard.sh serve` (port 8796), pinned by `scripts/decision-dashboard.lock`. Fetching needs GitHub access to the private `jeremylaratro/decision-dashboard`, or `DECISION_DASHBOARD_SOURCE`. Run `scripts/decision-dashboard.sh check` before committing dashboard changes |
| Knowledge graph | `graphify-out/` (git-ignored, built locally with the `graphify` skill) |
| Model IDs | Claude: `claude-opus-5-6`, `claude-sonnet-5-6`, alias `fable`, cyber `claude-mythos-5-2`. Codex: `gpt-6.1-sol` or `gpt-6.2-sol`, cyber `gpt-6-sol --cyber-access-program daybreak_blue`, `gpt-6.1-terra`, `gpt-6-astra` (untested). Checked 21 DEC 2026: the `opus` and `sonnet` aliases resolve to 5.5, and `gpt-6.2-terra` was refused on this account. Launch through the `codex-interop` skill |
| Threat model | `docs/THREAT-MODEL.md`. It sets how much security work a plan or review may ask for |
| Project library | `docs/PROJECT-LIBRARY.md`: skills `focused-tests`, `surface-parity-change`, `version-release`; agent `public-output-tracer` |
| Template sync | RepoTemplate `88d8158` (23 DEC 2026), with the `template-sync` skill |
| Owner-approved exceptions | None. The authorship policy above always applies, including to work written by a subagent or a peer model |
