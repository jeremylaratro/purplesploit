---
name: version-release
description: Gives the exact steps and known traps for cutting a PurpleSploit version, from the bump to the tag, wheel and GitHub release. Use before changing _version.py, writing a release entry in CHANGELOG.md, tagging, building artifacts, or answering whether a version is ready to ship.
---

# Version release

`CLAUDE.md` decides when release gates run. Tagging and publishing are visible to the public: do them only when the owner
asked for a release.

## 1. In the change's PR

Three files move together:

1. `python/purplesploit/_version.py`: the only version source. `pyproject.toml` reads it.
2. `python/tests/unit/api/test_server_s23.py`: asserts the literal version. This is the one people forget.
3. `CHANGELOG.md` at the repository root. `python/CHANGELOG.md` stopped at 6.9.1; leave it alone.

Also update the release in `docs/dashboards/overview.json`, then run `scripts/decision-dashboard.sh check`.

A new command or capability is a minor version and a fix is a patch. Write what a user can now do, and list known limits
and deferred work in the entry. Do not claim more than was run: 8.7.1 had to correct the wording of 8.7.0.

Find leftovers with `git grep -nF '<old version>'`. Matches in older changelog entries, plans and reviews are history.

## 2. Check

Run `tests/unit/api/test_server_s23.py` as the `focused-tests` skill describes. For a full release, follow
`docs/RELEASE_CHECKLIST.md`, and expect these problems. Check whether each still exists before you rely on it:

| Trap | What to do |
|---|---|
| `scripts/certify_release.py` accepts only version `7.0.0` and exits 1 for any other | Report certification as failed. It blocks publication until the script is fixed, as its own item |
| The CI `build` job needs the test and quality jobs. If either is red, no artifact is built or signed | Read the jobs, not only the tag. A local build is unsigned and cannot replace it |
| CI names the SBOM and provenance files `purplesploit-7.0.0.*` | Do not publish those names for another version |
| `recovery_rehearsal.py` and `release_manifest.py` have no `--help`. The first runs at once, in a temporary directory; the second needs `<dist dir> <output file>` | Read them first |

Never edit a gate just to make a release pass.

## 3. After the merge

1. Update `main` and confirm that `HEAD` is the merged commit and `_version.py` has the new version.
2. Build from a clean copy, so build output and local files stay out of the tree and the package:

   ```bash
   T="$(mktemp -d)"; git archive HEAD | tar x -C "$T"
   (cd "$T/python" && "$PY" -m build --outdir "$T/dist")
   "$PY" -m twine check "$T"/dist/*
   ```

   The build downloads its own setuptools. `--no-isolation` fails when the environment's setuptools is older than
   `pyproject.toml` requires. For a byte-identical build, set `SOURCE_DATE_EPOCH` and follow the "Reproducible build" step in
   `.github/workflows/ci.yml`.
3. If the change added data files, look for them in the wheel: `"$PY" -m zipfile -l "$T"/dist/*.whl`.
4. Create an annotated tag `vX.Y.Z` on the merged commit and push only that tag. In the middle of a run, record it as
   "quick checks only" and stop here: no GitHub release. Delete `"$T"`.

The authorship policy in `CLAUDE.md` covers the tag message and the release notes. The commit hook does not check those two.

## 4. Publish, only with the evidence

Publish the GitHub release only when all of this exists **for the tagged commit**:

- the end-of-run full suite and release gates passed (`CLAUDE.md`, "To finish the run");
- every item in `docs/RELEASE_CHECKLIST.md` has a result, including certification, the SBOM and the provenance manifest;
- the tag's CI `build` job passed and signed every artifact, and the transparency-log evidence is kept.

If anything is missing, failed or not run, do not publish. Report "tagged, not published" and name what is missing.
If a fix moved `main` past the tag, the fix needs a new version; never move a tag.

1. Download the signed files with `gh run download <run id> -n purplesploit-dist`. Do not attach the local build.
2. Create the release from the tag, titled `vX.Y.Z — <short name>`, with the wheel, the sdist and the evidence files.
3. Confirm with `gh release view vX.Y.Z --json tagName,assets`.

The Kali bundle is a separate deliverable that needs an offline wheelhouse: see `docs/guides/KALI-RELEASE-BUNDLE.md`.
A new runtime tool belongs in `packaging/kali-extras.json` in the same PR.

## Report

Give the version, commit, tag, whether it is published, artifact names, which checks passed, and which failed or did not run.
