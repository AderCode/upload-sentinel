# Upload Sentinel: instructions for Claude Code

Python library, CLI and HTTP service that validates file uploads against the OWASP File Upload Cheat Sheet. It is a **security tool**: a check that silently lets a bad file through is worse than a missing feature. The project is pre-1.0. The repository is public on GitHub, so anything pushed (branches, PR titles, commit messages) is visible to everyone. Releases are published to PyPI as `upload-sentinel`, and a published version can never be replaced. Never publish a package, change repository visibility or cut a release unless the maintainer asks.

`CONTRIBUTING.md` is the human-facing rulebook and `spec/SPEC.md` defines behaviour. This file is the short version for you; if they disagree, they win.

## Commands

```bash
pip install -e ".[dev]"                      # Python 3.11+ only
pytest                                       # whole suite, about a second
ruff check src/ tests/ && ruff format --check src/ tests/
mypy src/upload_sentinel --ignore-missing-imports
bandit -r src/upload_sentinel -ll            # security lint, medium and above (CI's security job)
python scripts/sync_spec_data.py             # copy spec/data/*.json into src/upload_sentinel/_data/
python scripts/sync_spec_data.py --check     # CI runs this
python scripts/gen_vectors.py --table        # regenerate spec/vectors/ and print a review table
python scripts/review_vectors.py             # summary of vector changes for the PR description
```

CI runs the tests on every Python version from 3.11 to the newest stable release (the matrix in `.github/workflows/ci.yml`), so do not use anything newer than 3.11. A new Python release goes into that matrix and the `pyproject.toml` classifiers together; `tests/test_supported_pythons.py` checks they agree.

## Where things are

- `src/upload_sentinel/validators/`: one module per control; `core.py` runs them in order (extension, content type, size, filename, magic bytes, content, then the optional malware check).
- `models.py` (`UploadInput`: filename plus bytes plus content type), `policy.py` (strict policy parsing), `textutil.py` (text rules), `server.py` and `cli.py` (service and command line).
- `spec/SPEC.md`, `spec/data/*.json`, `spec/policy.schema.json`, `spec/vectors/` are the language-neutral source of truth, kept so that any future port stays consistent. Python is the reference implementation. **Do not delete or fold this machinery back into Python.**
- `src/upload_sentinel/_data/` is generated from `spec/data/`; never edit it by hand.

## Rules for code you write

- **Fail closed.** If a file cannot be inspected (too large, malformed archive, unexpected encoding) the result is a failing finding, not a pass. A result fails only on a CRITICAL or HIGH finding, so choose severities deliberately.
- **Filenames are untrusted.** Use the helpers in `textutil.py` (ASCII-only case folding, basename on both `/` and `\`, trailing dots and spaces ignored, byte length). Do not use `str.lower()`, `pathlib` or `os.path` on them.
- **Never write uploaded content to disk;** validators work on bytes. The one exception is the command scanner's opt-in `input: file` mode (a private temporary file, deleted after every scan); do not add another without the maintainer's agreement.
- **Test first with the hostile input**, and make sure the new test fails without your change. Do not write tests that merely restate the implementation.
- **Behaviour change means spec change.** Update `spec/SPEC.md`, add cases in `scripts/gen_vectors.py`, regenerate, and put the output of `python scripts/review_vectors.py` in the PR description. The expected values come from the code itself, so a regenerated vector approves whatever the code now does. Treat any case that moves from failing to passing as a possible bypass.
- Edit data tables in `spec/data/`, then run the sync script.
- New dependencies need a reason; optional ones go in an extra.

## Workflow rules (enforced by hooks)

- Never commit or push to `main`, and never commit on a `release/X.Y.x` patch branch (changes reach it through pull requests, see CONTRIBUTING.md, Patching an older release; the branch rules on GitHub enforce this); never force-push; never use `--no-verify`; never rebase a pushed branch (merge `main` in instead).
- Branch names: `feat/ fix/ docs/ test/ refactor/ chore/` plus lowercase kebab-case. Patch branches for old releases are `release/X.Y.x`, created by the maintainer only.
- **Keep pull requests small:** one logical change, about 300 changed lines or fewer, split anything past 500. Not counted: generated `src/upload_sentinel/_data/`, `spec/vectors/` (JSON and files) and binary files; the vector case list in `scripts/gen_vectors.py` does count (CONTRIBUTING.md, What counts toward the limit). Large changes become stacked PRs. Prefer many small PRs over one big one.
- Commit messages: imperative summary of 72 characters or fewer, a body explaining why. End with the attribution line your instructions give.
- The PR description says what changed and why, calls out behaviour changes, says where reviewers should look hardest and what you could not verify.
- **Abuse-review every pull request before opening it** (`/abuse-review`): try to make the change pass a bad file, run slowly, use a lot of memory, crash or leak, measure it, and write the result in the description's Abuse review section. CI (`pr-description`) fails a pull request without one, and one whose description does not keep the PR template's four sections in order; copy the template, fill it in, and add any other sections after it. Speed-ups and fixes get the most suspicion.
- Merging is the maintainer's decision unless they have told you otherwise.
- Report vulnerabilities privately (see `SECURITY.md`); never describe an unfixed bypass in a public issue, branch name, PR title or description, commit message, code comment or document. Public text may state **scope** (what Upload Sentinel does not set out to do), never a way past a check it claims; such a gap goes into a draft security advisory until the fix ships (CONTRIBUTING.md, Writing about limits in public).

## Hooks and skills in this repository

`.claude/settings.json` registers `.claude/hooks/guard.py`:

- before a Bash command: blocks the git rules above, runs ruff, the spec-data sync check and pytest (`-W error`) before `git commit`, blocks `gh pr create` past 500 counted lines, and reminds you to include the vector summary when `spec/vectors/` changed;
- before `git push` (the **pre-push gate**): runs the same checks on the commit being pushed, plus mypy (no errors beyond those at the commit's merge base with `origin/main`, computed and cached rather than kept in a baseline file) and bandit as CI runs it, unless the remote already has the commit. Results are cached per tree in `.git/upload-sentinel-gate/`, and a passing `git commit` records its checks there, so the push after it only runs mypy and bandit. With uncommitted changes the checks run in a temporary worktree of the commit, never on your edits. Push as its own command, not chained after `git commit`. A tool that is not installed is skipped with a warning (CI runs it). A new commit takes about two minutes, a cached one well under a second; the hook timeout is 600 seconds;
- release tags (`v*`): refused unless the command sets `UPLOAD_SENTINEL_RELEASE_TAG` to the tag, e.g. `UPLOAD_SENTINEL_RELEASE_TAG=v0.3.1 git push origin v0.3.1`, and the tag is lightweight or tagged with a GitHub no-reply email (so no private address is published), points at a commit on `origin/main` that passes the gate, and that commit's `pyproject.toml` version and `CHANGELOG.md` heading (`## [X.Y.Z] - YYYY-MM-DD`) match it. **Set the marker only when the maintainer has explicitly asked for that release in the current conversation.** `--tags` and `--follow-tags` are refused. Patch releases from `release/X.Y.x` are tagged by the maintainer by hand;
- after an Edit or Write: lints edited Python, re-syncs edited `spec/data`, and reminds you to update the spec and vectors when behaviour files change.

When a hook blocks you, fix the cause; do not look for a way around it. Tell the maintainer if a hook is wrong. The hooks are a convenience gate, not a security boundary (a push inside a script is not seen); CI and branch protection enforce the rules.

Skills (slash commands in `.claude/skills/`): `/abuse-review` (try to exploit a change and write up the result), `/pre-pr` (checks, size, self-review, description before opening a PR), `/change-behaviour` (the spec-first workflow for a check), `/review-vectors` (review the regenerated conformance vectors), `/split-pr` (break a large branch into small PRs), `/release-check` (the release-readiness gate, run before any release). Use them; they encode the rules above.

Personal overrides belong in `.claude/settings.local.json` (gitignored), not in `settings.json`.
