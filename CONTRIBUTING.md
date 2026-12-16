# Contributing to Upload Sentinel

Thanks for helping. Upload Sentinel is a security tool, so the bar for correctness is higher than for most libraries: a check that silently lets a bad file through is worse than a missing feature. This guide explains how to set up, what a good change looks like, and how the spec and tests fit together.

## The short version

- **Security problems go to private reporting,** never a public issue (see [Reporting security issues](#reporting-security-issues)).
- **Branch from `main`** with a prefix: `feat/`, `fix/`, `docs/`, `test/`, `refactor/` or `chore/`.
- **Keep it small:** one logical change, about 300 changed lines or fewer.
- **Test with the hostile input,** and check the new test fails without your change.
- **Changed behaviour?** Update `spec/SPEC.md` and the conformance vectors in the same pull request.
- **Try to abuse your change** (bypass, slow, big, crash, leak) and write up what you measured.
- **Fill in the PR template:** What and why, Checklist, Abuse review, Notes for reviewers. CI checks it.
- **Run the checks** before you open the pull request (see [Before you open a pull request](#before-you-open-a-pull-request)).

## Contents

- [Reporting security issues](#reporting-security-issues)
- [Getting set up](#getting-set-up)
- [Branching and workflow](#branching-and-workflow)
- [Before you open a pull request](#before-you-open-a-pull-request)
- [Pull request descriptions](#pull-request-descriptions)
- [Abuse review](#abuse-review)
- [Keep pull requests small](#keep-pull-requests-small)
- [What a good change looks like](#what-a-good-change-looks-like)
- [Using AI tools](#using-ai-tools)
- [How the project is laid out](#how-the-project-is-laid-out)
- [Style](#style)
- [Pull request review](#pull-request-review)
- [Releasing (maintainers)](#releasing-maintainers)
- [Patching an older release (maintainers)](#patching-an-older-release-maintainers)
- [License](#license)

## Reporting security issues

**Do not open a public issue for a vulnerability**, including a validation bypass (a malicious file that is accepted when it should be rejected). Report it privately through the repository's **Security → Report a vulnerability** form on GitHub, and give us a reasonable time to fix it before disclosing.

Ordinary bugs (false positives, wrong messages, a crash on an ordinary file) are fine as public issues. A crash or hang that a crafted file can cause is a security issue: report it privately.

### Writing about limits in public

Everything in this repository is public: the docs, the spec, the CHANGELOG, code comments, issues, branch names, commit messages and pull request descriptions. In any of them you may state **scope**: what Upload Sentinel does not set out to do ("it is not a malware scanner", "the content of a `.txt` is not inspected", "this option is off by default"). You may **not** describe an unfixed way past a check it does claim (which field a check ignores, which encoding it misses, which format slips through). A gap like that is a vulnerability: report it, or if you are a maintainer record it, as a **draft security advisory** (Security → Advisories) and keep it there until the fix is released. Describing a gap in the pull request that closes it is fine **only if no released version has it**. If a release has it, fix it in the advisory's temporary private fork, and the fix becomes public with the advisory.

## Getting set up

Pick one:

- **Dev container** (VS Code, GitHub Codespaces): nothing to install. See [Dev container](#dev-container-optional).
- **Your own machine**: Python 3.11 or newer, then the commands below.

```bash
git clone https://github.com/AderCode/upload-sentinel.git
cd upload-sentinel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                    # should pass before you change anything
```

The `dev` extra installs everything the tests and checks need; the list is in `pyproject.toml` under `[project.optional-dependencies]`.

### Dev container (optional)

If you use VS Code, GitHub Codespaces or another tool that supports [dev containers](https://containers.dev), open the repository in the container and skip the steps above. `.devcontainer/devcontainer.json` gives you Python 3.12 with the dev extras installed, the Ruff, mypy and Python extensions, and port 8080 forwarded for `upload-sentinel serve`. It is a convenience for a consistent environment; CI is still the authority, and it tests every supported Python version.

## Branching and workflow

We use a trunk-based flow (often called GitHub flow): one long-lived branch, `main`, and short-lived branches that are merged back through pull requests. There is no `develop` branch. The only other long-lived branches are short-named patch branches for older releases (`release/MAJOR.MINOR.x`, see [Patching an older release](#patching-an-older-release-maintainers)), which exist only once an old version needs a fix.

- **`main` is always releasable.** CI must be green on it. Nobody commits or pushes to it directly, and it is never force-pushed. Every change arrives through a reviewed pull request.
- **Branch from the latest `main`** and give the branch a type prefix and a short kebab-case description:

  | Prefix | Use for |
  | --- | --- |
  | `feat/` | a new check, option or capability |
  | `fix/` | a bug fix (a validation bypass is reported and fixed privately first) |
  | `docs/` | documentation only |
  | `test/` | tests or conformance vectors only |
  | `refactor/` | behaviour-preserving restructuring |
  | `chore/` | tooling, CI, dependencies, repository housekeeping |

  For example `fix/trailing-dot-space-extension` or `docs/gitflow`.
- **Keep branches short-lived**, days rather than weeks, and small (see below). Long-running branches drift from `main` and produce the large, unreviewable pull requests we are trying to avoid.
- **Commit messages:** a summary line in the imperative mood, 72 characters or fewer ("Ignore trailing dots and spaces when determining a file's extension"), then a blank line and a body that explains *why*, not what. Commits are kept in the history, so make them meaningful; squash noise like "fix typo" or "wip" before you open the pull request, and do not rewrite history once review has started.
- **Open the pull request against `main`** and let CI run. A pull request is ready for review when CI is green and the description says what changed and why.
- **Keep your branch current by merging `main` into it**, not by rebasing, once anyone has looked at it. Never force-push a branch that is under review.
- **Merging:** a maintainer merges with a merge commit once CI is green and the review is done. The branch is deleted after the merge. Do not merge your own pull request unless you are a maintainer and the review is complete.
- **Hotfixes follow the same flow.** A fix is an ordinary `fix/` branch, reviewed and merged as quickly as it can be done safely. If an older release also needs it, the fix is then backported to that version's `release/` branch. Vulnerabilities are first reported and fixed privately (see [Reporting security issues](#reporting-security-issues)).
- **Releases** are cut by maintainers by tagging `main` (or, for a patch to an older version, its `release/` branch) as `vMAJOR.MINOR.PATCH` ([semantic versioning](https://semver.org); while the project is pre-1.0, a minor version may include breaking changes, which the release notes will call out).

## Before you open a pull request

Run the same checks CI runs:

```bash
pytest
ruff check src/ tests/
ruff format --check src/ tests/      # `ruff format src/ tests/` to fix
mypy src/upload_sentinel --ignore-missing-imports
python scripts/sync_spec_data.py --check
bandit -r src/upload_sentinel -ll    # security lint, medium and above, as CI runs it
```

Run them on what you push, not on uncommitted edits: a clean `git status` means the checks saw the commit you are sending.

CI runs the tests on every Python version from 3.11 to the newest stable release (the matrix in `.github/workflows/ci.yml`). If you can, run them on the oldest and newest you have; the code must not use syntax or standard-library features newer than 3.11. CI also fails on any warning (`pytest -W error`), so fix a deprecation when it appears instead of letting it pile up.

**When a new Python version is released,** add it to that matrix and to the `Programming Language :: Python` classifiers in `pyproject.toml` in one pull request. If the tests pass on it, merge it; if they do not, fix the cause first. `tests/test_supported_pythons.py` fails when the two lists disagree.

Then try to abuse the change and write up the result (see [Abuse review](#abuse-review)).

Keep each pull request to one logical change, and describe what changed and why. If the change alters behaviour (a check starts failing, a severity changes), say so explicitly in the description.

### What runs in CI

| Workflow | Check | What it does |
| --- | --- | --- |
| `ci.yml` | `test (3.11)` … `test (3.15)`, `test-os (macos-latest)`, `test-os (windows-latest)` | tests, spec-data sync, mypy (on 3.12) |
| `ci.yml` | `lint`, `docker` | ruff; builds the image and smoke-tests the service |
| `pr-description.yml` | `pr-description` | the description keeps the template's four sections |
| `security.yml` | `pip-audit` | known vulnerabilities in the dependencies of every extra |
| `security.yml` | `semgrep` | Semgrep `p/python` and `p/security-audit` rules on `src/`, fails at ERROR |
| `security.yml` | `bandit` | bandit on `src/upload_sentinel`, fails at medium or above |
| `security.yml` | `trivy` | the Docker image, fails on a fixable HIGH or CRITICAL vulnerability |
| `security.yml` | `zizmor` | the workflows in `.github/workflows`, fails at medium or above |

`security.yml` also runs every Monday, so an advisory published after a merge still shows up. A new advisory can make it fail on a pull request that did not cause it; fix it (usually a dependency or base-image bump) in its own pull request. A false positive is suppressed where it occurs, with a reason, never by lowering a threshold; the top of `security.yml` lists how for each tool. Scan results go to the job log only.

## Pull request descriptions

Every description starts from [the template](.github/pull_request_template.md), so reviewers find the same things in the same place:

1. **What and why:** the change and its reason; call out any behaviour change.
2. **Checklist:** keep every item, and tick the ones that apply.
3. **Abuse review:** what you tried and measured (below).
4. **Notes for reviewers:** where to look hardest, what you checked by hand, and the `scripts/review_vectors.py` output if vectors changed.

Add any sections of your own after these. CI checks that the four are there, in order, with the first and third filled in. GitHub fills in the template when you open a pull request on the website; with the API or another tool, copy it in.

## Abuse review

Every pull request is reviewed as an attacker would use it before it is merged, by its author and by its reviewer. Fill in the **Abuse review** section of the pull request with what you tried and measured; CI fails a pull request whose section is empty. Questions to answer, with a measurement or a test rather than a guess:

- **Can a file get through?** Anything that now passes and failed before (`scripts/review_vectors.py`), a parse path that does not fail closed, or a reader that sees the file differently.
- **Can it be made slow?** Time the worst input at two sizes up to the default limits: twice the time is fine, four times is quadratic. Look for regular expressions that retry from every position and for work repeated per candidate.
- **Can it be made big?** Peak memory on the worst input, including a file of millions of *distinct* values; anything kept between requests needs a limit in entries and in bytes.
- **Can it be made to crash?** Conversions with limits (`int()` on very long numbers), unexpected types, exceptions in threads, deep nesting.
- **What does it reveal or share?** Timing differences, state shared between requests, what ends up in messages and logs.

Speed-ups and fixes deserve the most suspicion: they change code that was already reviewed. With Claude Code, `/abuse-review` walks through these. A problem that affects a released version goes into a draft security advisory, not the pull request (see [Writing about limits in public](#writing-about-limits-in-public)).

## Keep pull requests small

Small pull requests get merged; large ones sit. We would much rather work through 200 small pull requests than leave three huge ones that nobody has the time to review properly. This matters more, not less, now that AI tools make it easy to produce a lot of code quickly: the limit on this project is human review time, not typing.

- **One logical change per pull request.** A bug fix, a new check, a refactor and a docs rewrite are four pull requests.
- **Aim for roughly 300 changed lines or fewer** of hand-reviewed code (tests included), and expect a request to split anything past about 500. See *What counts toward the limit* below for the exceptions.
- **Separate mechanical changes from behaviour changes.** Renames, moves and formatting go in their own pull request so the behaviour change is not buried.
- **Split big features into steps that each stand on their own**: for example the data and spec first, then the check, then the CLI option. Each step should pass CI by itself. It is fine to open the next pull request on top of the previous branch while you wait, and to say so in the description.
- **If you are unsure how to split something, open an issue first** and describe the plan. We will help you find the seams.

### What counts toward the limit

The limit measures what a person has to read. These do **not** count:

- **`src/upload_sentinel/_data/`**: a copy of `spec/data/` made by `scripts/sync_spec_data.py` (CI checks they match). The `spec/data/` change itself counts.
- **`spec/vectors/`** (the JSON and `spec/vectors/files/`): written by `scripts/gen_vectors.py` from what the code now does. Reviewers do not read it line by line; they read the case list in `scripts/gen_vectors.py`, which **does** count, and the summary from `python scripts/review_vectors.py`, which **must** be in the pull request description whenever `spec/vectors/` changes. A pull request that only regenerates vectors (no case list change) is fine at any size, with that summary.
- **Binary files** (git cannot count their lines).

Everything else counts: code, tests, docs, the spec, data tables and the vector case list. Mechanical changes (renames, moves, formatting) count too, but go in their own pull request so a reviewer can skim them.

A pull request that is too large to review will be asked to split rather than reviewed as is. That is not a judgement on the work; it is how we keep the queue moving.

## What a good change looks like

- **Fail closed.** When a file can't be inspected (too large, malformed archive, unexpected encoding), the result should be a failing finding, not a silent pass.
- **Add a test for every bypass you close**, and a vector when the behaviour is part of the spec. Test the *hostile* input: the odd filename, the polyglot, the truncated archive.
- **Be careful with text handling.** Filenames are untrusted. Use the helpers in `textutil.py` (ASCII-only case folding, basename on both `/` and `\`, byte length) rather than `str.lower()`, `pathlib` or `os.path`, whose behaviour differs by platform and Unicode version. The reasons are written up in the spec.
- **Don't write uploaded content to disk.** Validators work on bytes in memory. The only exception is the command scanner's opt-in `input: file` mode, which writes a private temporary file and deletes it after every scan.
- **New dependencies need a reason.** The core library has few dependencies on purpose. Heavy or optional ones belong in an extra (like `serve` or `image`).
- **Keep [docs/asvs-mapping.md](docs/asvs-mapping.md) true.** If a change adds or alters a check that supports an ASVS requirement, name it in the pull request and update that row (status, limits, tests) in the same change.
- **Severity matters.** A result fails only on a CRITICAL or HIGH finding. Think about which one a new check should be, and say why in the pull request.

## Using AI tools

AI assistants are welcome here and we encourage you to use them: for drafting code and tests, exploring the codebase, writing documentation, and reviewing your own change before you submit it. The rules are about accountability, not about how the code was produced.

- **You are the author.** Whatever a tool wrote, the pull request is yours. You must have read every line, understand it, and be able to explain and defend it in review. "The AI did it" is not an answer to a review comment.
- **Review the output before you submit it.** Run the checks yourself, read the diff, and delete what is unneeded: extra abstractions, speculative options, comments that restate the code, unrelated edits.
- **Verify what the tool tells you.** Check that the libraries, functions and flags it used actually exist in the versions we support (Python 3.11+), and that any claim in the pull request description is true.
- **Be extra careful on security-sensitive code.** For validators, parsing and archive or filename handling, generated code often looks right and has a subtle hole. Think about hostile inputs yourself rather than trusting the tool's reasoning.
- **Do not let a tool write the tests that vouch for its own code.** A test that merely restates the implementation proves nothing. For every bypass or bug you fix, check that the new test fails without the fix, and review conformance vector changes by hand (see above).
- **Keep it small.** AI makes large changes cheap, which is exactly why the size limits above apply to it in full.
- **Respond to review yourself.** Don't paste review comments into a tool and push whatever comes back without reading it.
- **No unreviewed bulk submissions.** Automated or drive-by pull requests and issues that the sender has not read will be closed.

### Claude Code

This repository is set up and optimised for [Claude Code](https://claude.com/claude-code), and we recommend it. Everything a session needs is committed under `.claude/`:

- **`.claude/CLAUDE.md`** gives the agent the project's commands, layout and rules, so it starts every session knowing them.
- **Hooks** (`.claude/settings.json`, `.claude/hooks/guard.py`) enforce the workflow as the agent works: no commits or pushes on `main`, no force-pushes or `--no-verify`, branch naming, lint, the spec-data sync check and the tests before every commit and again, with mypy (no errors beyond `main`'s) and bandit, on each new commit before a push (checked out cleanly if the working tree has uncommitted changes, and remembered in `.git/upload-sentinel-gate/` so each commit is checked once), a size limit on pull requests, and reminders to update the spec and conformance vectors. Release tags (`v*`) are refused unless the command names the tag and the release is consistent (see `.claude/CLAUDE.md`); the tag ruleset on GitHub still decides who may push them.
- **Skills** (`.claude/skills/`) are slash commands for the common jobs: `/pre-pr` (check a branch before opening a pull request), `/abuse-review` (try to exploit a change before it is merged), `/change-behaviour` (change a check the spec-first way), `/review-vectors` (review the regenerated conformance vectors), `/split-pr` (break a large branch into small pull requests) and `/release-check` (the release-readiness gate).

The hooks are a convenience for the agent, not a security boundary: a command that hides `git push` (a script, a shell function) is not seen. They do not replace review, CI or branch protection, and everything above still applies to you as the author. Personal settings go in the gitignored `.claude/settings.local.json`. Other tools are welcome, and the same rules apply to them.

You do not need to disclose that you used an AI tool, but saying so in the description (and what you checked by hand) helps reviewers know where to look.

## How the project is laid out

| Path | What it is |
| --- | --- |
| `src/upload_sentinel/validators/` | One module per control (extension, content type, size, filename, magic bytes, content, malware), plus helpers the content check uses (image headers, active content, CSV formulas) |
| `src/upload_sentinel/scanners/` | The malware engines (ClamAV, YARA, ICAP, HTTP, command) and scanner plugins |
| `src/upload_sentinel/sanitizers/` | Helpers for the application: safe filenames, `Content-Disposition` headers and image rewriting |
| `src/upload_sentinel/core.py` | `UploadSentinel`, which runs the validators in order and combines the findings |
| `src/upload_sentinel/policy.py` | Strict parsing of YAML/JSON policy files |
| `src/upload_sentinel/server.py`, `cli.py` | The HTTP service and the command line |
| `spec/SPEC.md` | The normative description of the behaviour |
| `spec/data/*.json` | Shared data tables: dangerous extensions, signatures, MIME types, reserved names, limits |
| `spec/policy.schema.json` | JSON Schema for policy files |
| `spec/vectors/` | The conformance vectors: the exact expected findings for each input |
| `scripts/` | `sync_spec_data.py` (copy `spec/data/` into the package), `gen_vectors.py` (write the vectors), `review_vectors.py` (summarise vector changes for a pull request) |
| `tests/` | Unit tests plus the conformance runner |
| `tests/e2e/` | The end-to-end test CI's `docker` job runs against the built image: `cases.json` holds every expected answer, `fixtures.py` builds the uploads (harmless payloads only), `check_service.py` sends them with curl; the same job runs an OWASP ZAP scan from `openapi.yaml`, and `zap-rules.tsv` lists any rule it ignores, with the reason |

### The spec is the source of truth

Behaviour is defined in `spec/SPEC.md` and pinned by the conformance vectors, so that any implementation (the Python package is the reference one) can be checked against the same corpus. That has three consequences for contributors:

1. **Data tables live in `spec/data/`, not in Python.** Edit the JSON there, then run:

   ```bash
   python scripts/sync_spec_data.py
   ```

   This copies the files into `src/upload_sentinel/_data/`, which is what ships in the package. CI fails if the two copies differ.

2. **Behaviour changes update the spec and the vectors.** If you change what a validator reports, update the relevant section of `spec/SPEC.md` and the case list in `scripts/gen_vectors.py`, then regenerate:

   ```bash
   python scripts/gen_vectors.py          # rewrites spec/vectors/*.json
   python scripts/gen_vectors.py --table  # also prints each case's result for review
   ```

   The expectations are produced by the current implementation, so they approve whatever the code now does. Review them through the summary:

   ```bash
   python scripts/review_vectors.py      # paste the output into the pull request description
   ```

   It lists, first, every case that moved from fail to pass, every failing finding that disappeared and every removed case: each needs a written reason in the description, because that is how a bypass shows up. Then it lists the rest (new failures, findings added, new cases). A regenerated vector that now says `pass` where it used to say `fail` is exactly the kind of regression the corpus exists to catch.

   **A maintainer approves every change** to `spec/`, the vectors and their scripts (see `.github/CODEOWNERS`). You still regenerate the vectors in your pull request, since CI checks the code against them, but what the project promises changes only with a maintainer's sign-off.

3. **Policy changes update the schema.** `tests/test_policy_schema.py` checks that the Python parser and `spec/policy.schema.json` accept and reject exactly the same documents.

## Style

`ruff` enforces formatting, import order and a set of lint rules (including the `flake8-bandit` security rules); `mypy` runs in strict mode. Line length is 100. Public functions need type annotations and short docstrings that say what they guarantee, not how they work.

## Pull request review

A maintainer will review your change, including its abuse review. Expect questions about edge cases, especially for anything touching the validators. Small, focused pull requests are reviewed first (see above). See [Branching and workflow](#branching-and-workflow) for how to keep your branch up to date once review has started.

## Releasing (maintainers)

Releases are published to PyPI by `.github/workflows/release.yml` when a version tag is pushed. It uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no API token is stored in the repository. A published version cannot be replaced, only yanked, and PyPI trusts the workflow rather than a person, so the safeguards below are **required**, not optional.

**One-time setup (maintainer, already done for `upload-sentinel`; kept here for reference and for a fork or a new project name):**

1. **PyPI.** Add a trusted publisher (your account, Publishing): project name `upload-sentinel`, owner `AderCode`, repository `upload-sentinel`, workflow `release.yml`, environment `pypi`. Before a project's first release this is a *pending* publisher, which becomes a normal one once the first release is published.
2. **GitHub environment `pypi`** (Settings, Environments): add yourself as a **required reviewer** (so every publish needs a manual approval) and limit deployments to tags matching `v*`. Without a reviewer, the environment would approve itself.
3. **Tag ruleset** (Settings, Rules): restrict creating, updating and deleting `v*` tags to maintainers.
4. Turn on branch protection for `main` (require a pull request and the CI checks, block force-pushes), which is what makes "from `main`" mean reviewed code.
5. Add a branch ruleset for `release/**` with the same rules (require a pull request and the CI checks, block force-pushes and deletion) and restrict who can create those branches. The release check trusts a commit on `release/X.Y.x` exactly as it trusts one on `main`, so these branches need the same protection.

**Release readiness (before step 1 below).** A release ships only when all of these hold. Run them with the `/release-check` skill, or by hand, and put the results in the release pull request:

1. **Nothing open is disclosed.** Search the public text (README, `spec/`, `docs/`, `CHANGELOG.md`, `SECURITY.md`, code comments, and the descriptions of pull requests merged since the last release) for anything that describes a way past a check that is not fixed in this release. Reword it as scope, remove it, or fix the gap. Commit messages cannot be changed; prefer fixing what they describe.
2. **Every known gap is closed or recorded.** List the known gaps (open draft advisories, open issues, anything found while preparing the release). Each one is either fixed in this release or has a draft advisory with its severity and a plan.
3. **The docs are true.** Every claim in the README tables is re-run against the code (the examples in the tables really fail with those severities), no count is written out that will drift as the project grows (point to the file that holds the list instead), every policy example parses, `spec/SPEC.md` section 6 states scope only, `docs/asvs-mapping.md` statuses match the tests, and `CHANGELOG.md` covers every pull request merged since the last release, with breaking changes marked and an *Upgrading* note when there are any.
4. **The tests are real.** CI is green on `main`, including the newest stable Python release, with no test skipped for a missing library (`tests/test_test_dependencies.py` enforces this in CI); every check added since the last release has hostile tests that failed before it and conformance vectors; and `python scripts/review_vectors.py --base vX.Y.Z` (the last release) shows nothing that moved toward passing without a reason.
5. **The version is set.** `pyproject.toml` and the `CHANGELOG.md` heading name the new version.

**For each release:**

1. In a pull request, move the `Unreleased` entries in `CHANGELOG.md` under the new version heading and date, and set `version` in `pyproject.toml`. Merge it.
2. From an up-to-date `main`, tag and push: `git tag v0.1.0 && git push origin v0.1.0`. The workflow stops unless the tag equals `v` plus the version in `pyproject.toml` **and** the tagged commit is on `main` (or on the matching `release/X.Y.x` branch).
3. The workflow rebuilds from the tag, runs the spec-data check and the tests, checks the distributions with `twine check`, and waits for your approval in the `pypi` environment before publishing. Check the build output before you approve.
4. Once PyPI has accepted the files, the workflow creates the GitHub Release for the tag with the changelog notes, the built files and signed build provenance. If you turned on *release immutability* (Settings, General), the tag and those files are locked from then on. The release is only created after a successful publish, so a failed publish never leaves a locked release behind.

## Patching an older release (maintainers)

Only the latest release and `main` are normally supported, but when an older version needs a fix (for example a security fix for 0.1.x while `main` is already 0.2), do it as a routine release rather than improvising under pressure. The tooling is ready: CI runs for pull requests into `release/**`, and `release.yml` accepts a tag whose commit is on `release/MAJOR.MINOR.x` for that tag's own MAJOR.MINOR.

1. **Fix it on `main` first** with an ordinary `fix/` pull request, unless `main` no longer contains the code. Vulnerabilities are fixed privately first.
2. **Create the patch branch once**, from the last release tag of that line: `git switch -c release/0.1.x v0.1.0 && git push -u origin release/0.1.x`. Do not commit on it directly. The branch is protected, like `main`. **Bring the tooling up to date first:** a workflow runs from the commit it is triggered on, so a branch cut from a tag that predates `release/**` support still has the old `ci.yml` and `release.yml` (no CI, and a tag there would be refused). Open a pull request into the new branch that copies `.github/workflows/ci.yml` and `.github/workflows/release.yml` from `main`, and merge it before backporting anything. This is already done for `release/0.1.x` if that branch exists.
3. **Backport.** Branch from it (`git switch -c fix/backport-thing release/0.1.x`), cherry-pick the fix with `git cherry-pick -x <sha>`, and open a pull request **into `release/0.1.x`**. Bump `version` in `pyproject.toml` (`0.1.1`) and add a `CHANGELOG.md` entry for it in the same pull request.
4. **Tag and publish** after it merges: `git tag v0.1.1 <merge-commit> && git push origin v0.1.1`, then approve the publish. The workflow refuses the tag unless the commit is on `main` or on `release/0.1.x` and the tag matches `pyproject.toml`.
5. **Update `main`'s `CHANGELOG.md`** so the 0.1.1 entry is there too.

A published tag is immutable, so a patch is always a new tag, never a moved one.

## License

By contributing you agree that your contributions are licensed under the project's [MIT License](LICENSE).
