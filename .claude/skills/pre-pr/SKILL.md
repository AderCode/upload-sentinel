---
name: pre-pr
description: Run before opening a pull request in this repo. Verifies the branch name, runs every check CI runs, measures the diff against the size limit, self-reviews the diff, and drafts the PR description, including its abuse review. Use when the user says "open a PR", "ready for review", or "ship it".
---

# Pre-PR checklist

Follow `CONTRIBUTING.md` (Branching and workflow, Keep pull requests small, Using AI tools). Stop and fix at the first failure; do not open the PR until everything here passes.

1. **Branch.** `git branch --show-current` must match `(feat|fix|docs|test|refactor|chore)/kebab-case`. If it is `main`, create a branch first. Commits are meaningful: imperative summary of 72 characters or fewer, a body that explains *why*. Squash "wip" or "fix typo" commits that have **not** been pushed.
2. **Checks.** Run all of these and read the output:
   ```bash
   pytest
   ruff check src/ tests/
   ruff format --check src/ tests/
   mypy src/upload_sentinel --ignore-missing-imports
   python scripts/sync_spec_data.py --check
   ```
3. **Size.** Count changed lines against `origin/main`, leaving out what CONTRIBUTING.md says does not count (generated `src/upload_sentinel/_data/`, `spec/vectors/`, binary files):
   ```bash
   git diff --numstat origin/main...HEAD -- . ':!src/upload_sentinel/_data' ':!spec/vectors'
   ```
   Around 300 lines or fewer is the target; over about 500 must be split, so use the `/split-pr` skill instead of opening it.
4. **Self-review the whole diff** (`git diff origin/main...HEAD`) as if you were the reviewer: unrelated edits, leftover debugging, speculative options, comments that restate the code, anything you cannot explain. Remove them.
5. **Tests prove the change.** For every bug or bypass fixed, the new test must fail without the fix. Check by stashing the source change, or by reasoning about it explicitly, and say so.
6. **Behaviour changed?** Then `spec/SPEC.md` and the cases in `scripts/gen_vectors.py` are updated, `spec/vectors/` is regenerated, and the vector diff has been reviewed (use `/review-vectors`); the output of `python scripts/review_vectors.py` goes in the description.
7. **Abuse review.** Run `/abuse-review` on the change: try to make it pass a bad file, run slowly, use a lot of memory, crash or leak, and measure. Fix what you find (with a failing-first test) before going on.
8. **Description.** Copy `.github/pull_request_template.md` and fill it in, keeping its four sections in order and every checklist item (tick what applies): **What and why** (call out any behaviour change), **Checklist**, **Abuse review** (what you tried and measured), **Notes for reviewers** (where to look hardest, what you verified by hand and what you could not, and the `review_vectors.py` output if vectors changed). Put anything else in your own sections after those. End it with the attribution line from your instructions. The `pr-description` CI check fails a description that breaks this outline.
9. Only then `git push -u origin <branch>` and `gh pr create --base main`.
