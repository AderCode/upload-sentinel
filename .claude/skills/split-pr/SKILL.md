---
name: split-pr
description: Split a large branch into small, independently reviewable pull requests. Use when a branch exceeds the roughly 500 changed-line limit, when the pre-PR size check fails, or when the user asks to break a change up.
---

# Splitting a large change

Small pull requests get reviewed; large ones sit (`CONTRIBUTING.md`, Keep pull requests small). Do this on the maintainer's go-ahead after proposing the plan.

1. **Measure and map.** `git diff --stat origin/main...HEAD` (ignore `src/upload_sentinel/_data/` and `spec/vectors/`: they do not count toward the limit, see CONTRIBUTING.md). Group the files by purpose.
2. **Find the seams.** Good boundaries, roughly in this order:
   - mechanical changes (renames, moves, formatting, dependency bumps) separate from behaviour changes,
   - shared data and spec first (`spec/data`, `spec/SPEC.md`, the schema), then the check that uses it, then the CLI or service option, then docs,
   - tests and vectors travel with the code they cover,
   - a bug fix is never bundled with a refactor.
3. **Propose the plan to the user** as a list: branch name, what it contains, approximate lines, order and dependencies. Each slice must be about 300 lines or fewer and pass CI on its own. Wait for approval.
4. **Build the slices from the original branch** (leave it untouched until the last slice is merged):
   ```bash
   git switch -c <type>/<slice-1> origin/main
   git checkout <original-branch> -- <paths for this slice>   # or git checkout -p for partial files
   ```
   Run the `/pre-pr` checks on every slice. Stack later slices on the previous branch (`git switch -c <type>/<slice-2> <type>/<slice-1>`) and say so in the PR description, or wait for the earlier slice to merge and branch from `main`.
5. **Open one PR per slice**, each with its own description that links to the others ("part 2 of 3"). Never force-push or rebase a branch that has been pushed; after a lower slice merges, merge `main` into the next one.
6. **Check the sum.** When all slices are merged, `git diff <original-branch> main` should show nothing meaningful. Then the original branch can be deleted.
