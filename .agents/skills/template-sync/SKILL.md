---
name: template-sync
description: Update this repository from RepoTemplate, the shared project template. Use when the owner says "sync the template", "update from the template" or "check for template updates", or when the delivery-standard version here is older than the template's. Merges updates in and keeps project-specific instructions.
---

# Template sync

Bring template updates into this repository by **merging, never overwriting**. In RepoTemplate itself
there is nothing to sync: stop.

## 1. Look for updates

```bash
T="$(mktemp -d)" && git clone -q https://github.com/aradex-io/RepoTemplate.git "$T"
git -C "$T" log -1 --format=%h                                            # latest template commit
grep -h 'delivery-standard:begin' "$T/CLAUDE.md" CLAUDE.md AGENTS.md      # shared block versions
```

If `$T/.agents/skills/template-sync/SKILL.md` differs from this file, follow the template's version from here on.

The "Template sync" row of the bindings table (below the shared block) holds the last commit synced.
List what changed since then:

```bash
git -C "$T" log --oneline <last>..HEAD
git -C "$T" diff <last>..HEAD
```

No row, or an unknown commit: compare each file in step 2 directly. Nothing new: say so and stop.

## 2. Merge, on a new branch from fresh `origin/main`

| What | How |
|------|-----|
| Shared block, between the `delivery-standard:begin` and `:end` markers in `CLAUDE.md` or `AGENTS.md` | Replace the whole block with the template's, byte for byte. If it was edited here, show the owner that edit first |
| `.agents/skills/template-sync/` and `.agents/skills/project-library/` | Copy. Each has a relative symlink in `.claude/skills/`; create it if it is missing. If this project already has a different skill with that name, ask the owner first |
| Scripts, agents, commands and guides that came from the template | Apply only the template's change to the local file. Skip files this project does not use |
| Bindings table, owner-approved exceptions, `docs/THREAT-MODEL.md`, `docs/PROJECT-LIBRARY.md`, the project's own agents and skills, roadmap, everything else | The project's own. Keep it. Add a row or section only if the template added one, filled in for this project |

- If an update conflicts with a project rule or an owner-approved exception, keep the project's text and
  ask the owner.
- Then search the project's other instructions for text that the new block contradicts, and correct it.
- If `docs/PROJECT-LIBRARY.md` is missing, copy the empty one and add "build the project library" to the
  roadmap as its own item. Do not build it during a sync.
- Never bring over the template's changelog, roadmap, plans or placeholder text.

## 3. Finish

1. Set the "Template sync" row to the new template commit.
2. Check that the block matches: this prints nothing.
   `diff <(sed -n '/delivery-standard:begin/,/delivery-standard:end/p' "$T/CLAUDE.md") <(sed -n '/delivery-standard:begin/,/delivery-standard:end/p' CLAUDE.md)`
   (use `AGENTS.md` if the block lives there).
3. Read the diff for lost project text. Run this project's quick checks, not its full suite.
4. Commit, PR, merge and delete the branch by this project's rules. Tell the owner what changed, what was
   skipped and why.
