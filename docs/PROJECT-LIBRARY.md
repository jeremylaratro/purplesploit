# Project library

This project's own agents and skills. The `project-library` skill builds and maintains them.

**Status:** built 23 DEC 2026, reviewed by the other model family, and tried in fresh Claude and Codex sessions.
**Last review:** 23 DEC 2026

The library covers developing, testing, documenting and releasing the framework. It holds no attack procedures.

## Needs

Evidence is from Git history, reviews and CI, mainly from 20 NOV to 23 DEC 2026.

| Need | Evidence that it recurs | Answer: skill, agent or neither | Name |
|------|-------------------------|---------------------------------|------|
| Run the right small test, in the right environment, and read it correctly | Linked worktrees have no `.venv`, and the system Python fails at import; `test_review_fixes.py` starts a real tool against a fixed address; CI on `main` failed in every recent run checked | Skill | `focused-tests` |
| Keep the CLI, TUI and web equal | 51e0da4, 17c84aa, aef4e28, 2353dd0, c459f5c; ten defects in `WEB-CONSOLE-UNIFICATION-AUDIT-05DEC2026.md`; wrong report shapes in 9f17101 | Skill | `surface-parity-change` |
| Cut a version without missing a file or overstating the checks | 18 versions from 3 to 14 DEC; `_version.py` and its pinned test changed 26 times each since 10 NOV; the certification script still accepts only 7.0.0 | Skill | `version-release` |
| Find outputs that leak a credential or read the wrong shape | Repeated fixes: b0a5cde, dccedc8 (two classifier gaps and a report leak), ae38079 (secrets in values) | Agent: a wide search with a short answer | `public-output-tracer` |

## Library

| Name | Kind | Use it for | Model tier (agents) | Tested in Claude / Codex |
|------|------|------------|---------------------|--------------------------|
| `focused-tests` | Skill | Choosing, running and reading small tests | | Yes / Yes |
| `surface-parity-change` | Skill | Adding or changing capabilities, commands, results and pages | | Yes / Yes |
| `version-release` | Skill | Bumping, building, tagging and publishing a version | | Yes / Yes |
| `public-output-tracer` | Agent | Tracing values to every output, read-only | Middle | Yes / Yes |

`.codex/` is git-ignored here, so add the Codex agent with `git add -f`.

## Sources

No wording was copied from the published examples, and their licenses were not checked. Check before reusing any text.

| Used in | Source | License, if reused |
|---------|--------|--------------------|
| All | This repository: source, tests, CI, reviews and Git history | |
| `focused-tests` | [pytest exit codes](https://docs.pytest.org/en/stable/reference/exit-codes.html), read 23 DEC 2026 | Not reused |
| `surface-parity-change` | [setuptools data files](https://setuptools.pypa.io/en/latest/userguide/datafiles.html), read 23 DEC 2026 | Not reused |
| `public-output-tracer` | [Claude Code subagents](https://code.claude.com/docs/en/sub-agents) and [Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents), read 23 DEC 2026 | Not reused |
| `public-output-tracer` | Published agents [code-explorer](https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/feature-dev/agents/code-explorer.md), [silent-failure-hunter](https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/pr-review-toolkit/agents/silent-failure-hunter.md) and [pr-test-analyzer](https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/pr-review-toolkit/agents/pr-test-analyzer.md), for structure | Not reused |

## Considered and rejected

So that nobody proposes them again without new evidence.

| Idea | Why not |
|------|---------|
| Validation technique or executor skill | The busiest code in November, but it would hold attack procedures, which this library excludes. Its CLI, output and test wiring is covered above |
| aranum re-vendoring skill | Done twice. `vendor/aranum/VENDOR-SYNC.md` has the procedure, and two tests guard it |
| Module authoring skill | `docs/guides/MODULE_DEVELOPMENT.md` exists; the registry steps are in `surface-parity-change` |
| Kali bundle skill | `docs/guides/KALI-RELEASE-BUNDLE.md` covers it |
| Documentation or changelog agent | The installed `documentation-recalibration` and `doc-refresh` skills cover it |
| Test-runner agent | Choosing the test is the hard part, and the skill covers it |
| Planning or code review agents | `codex-interop` and the installed reviewers cover it |
