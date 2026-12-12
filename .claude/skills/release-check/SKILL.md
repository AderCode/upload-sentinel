---
name: release-check
description: Run the release-readiness gate before a release of upload-sentinel. Checks that nothing unfixed is disclosed, every known gap is closed or recorded privately, the docs are true, the tests are real and the version is set. Use when the maintainer asks to prepare, check or cut a release.
---

# Release readiness

`CONTRIBUTING.md` (Releasing, Release readiness) is the rule; this is how to run it. Work through every step, fix what you can in small pull requests (one finding, one PR), and report the rest to the maintainer. Never publish, tag or create an advisory unless the maintainer asks. Let `PREV` be the last release tag (`git describe --tags --abbrev=0`).

## 1. Nothing open is disclosed

Public text may state scope, never a way past a check the tool claims.

```bash
grep -rn -i -E "not detected|not recogni[sz]ed|not covered|only reads|reads only|left out|bypass|evade|slip past|is not checked|misses" \
  README.md spec/ docs/ CHANGELOG.md SECURITY.md src/ --include=*.md --include=*.py
gh api --paginate "repos/AderCode/upload-sentinel/pulls?state=closed&per_page=100" \
  --jq '.[] | select(.merged_at != null) | "#\(.number) \(.title)\n\(.body // "")"' > /tmp/prs.txt
```

For each hit (in the docs, and in pull requests merged since `PREV`), decide: scope (fine), a gap fixed in this release (fine), or an **open** gap (reword as scope, remove, or close the gap). Edit pull request descriptions with `gh api -X PATCH repos/AderCode/upload-sentinel/pulls/N -F body=@file`. Commit messages cannot change; prefer fixing what they describe.

## 2. Every known gap is closed or recorded

List open draft advisories (ask the maintainer if you cannot read them), open issues, and anything found in step 1 or while working. For each: fixed in this release, or a draft advisory with severity and plan. Probe the defaults with hostile inputs too, for example renamed archives, nested archives, unusual filename characters, polyglots and malformed headers, and treat anything that passes but should not as a gap.

## 3. The docs are true

- Re-run every row of the README's example table and coverage claims against the code. Replace any written-out count that grows with the project (signature extensions, vectors, dangerous list) with a pointer to the file that holds the list.
- Parse every YAML policy in the README and `examples/` with `Policy.from_yaml`/`Policy.load`.
- `spec/SPEC.md` section 6 states scope only; `docs/asvs-mapping.md` statuses match the tests that the rows name.
- `CHANGELOG.md` covers every pull request merged since `PREV` (`git log --merges --oneline PREV..origin/main`), marks breaking changes, and has an *Upgrading* note when there are any.

## 4. The tests are real

- The newest stable Python release is in the CI matrix and the classifiers (check python.org/downloads; `tests/test_supported_pythons.py` keeps the two in step).
- CI green on `main`, and no test skipped for a missing library (`tests/test_test_dependencies.py` fails CI otherwise).
- Every pull request merged since the last release has a filled-in **Abuse review** section (`gh pr list --state merged --search "merged:>DATE"`, then read each). Re-run `/abuse-review` on the release as a whole for anything that touched validators, scanners, the server or performance.
- Every check added since `PREV` has hostile tests and vectors: `git diff --stat PREV..origin/main -- src/upload_sentinel/validators tests spec/vectors`.
- `python scripts/review_vectors.py --base PREV`: anything that moved toward passing needs a reason.
- Optionally trace unexecuted lines in the validators and add hostile tests for unreached fail-closed branches.

## 5. The version is set

`pyproject.toml` `version` and the `CHANGELOG.md` heading name the new version, in the release pull request.

## Report

Give the maintainer one table: each step, pass or the findings, and what was fixed (with pull request numbers) or recorded as an advisory. The release is ready only when every row passes.
