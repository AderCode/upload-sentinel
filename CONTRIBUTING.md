# Contributing to Upload Sentinel

Thanks for helping. Upload Sentinel is a security tool, so the bar for correctness is higher than for most libraries: a check that silently lets a bad file through is worse than a missing feature. This guide explains how to set up, what a good change looks like, and how the spec and tests fit together.

## Reporting security issues

**Do not open a public issue for a vulnerability**, including a validation bypass (a malicious file that is accepted when it should be rejected). Report it privately through the repository's **Security → Report a vulnerability** form on GitHub, and give us a reasonable time to fix it before disclosing.

Ordinary bugs (false positives, crashes, wrong messages) are fine as public issues.

## Getting set up

You need Python 3.10 or newer.

```bash
git clone https://github.com/AderCode/upload-sentinel.git
cd upload-sentinel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

The `dev` extra installs everything the tests need (the HTTP service dependencies, Pillow, `jsonschema`, `ruff` and `mypy`).

### Dev container (optional)

If you use VS Code, GitHub Codespaces or another tool that supports [dev containers](https://containers.dev), open the repository in the container and skip the steps above. `.devcontainer/devcontainer.json` gives you Python 3.12 with the dev extras installed, the Ruff, mypy and Python extensions, and port 8080 forwarded for `upload-sentinel serve`. It is a convenience for a consistent environment; CI is still the authority, and it also tests Python 3.10, 3.11 and 3.13.

## Before you open a pull request

Run the same checks CI runs:

```bash
pytest
ruff check src/ tests/
ruff format --check src/ tests/      # `ruff format src/ tests/` to fix
mypy src/upload_sentinel --ignore-missing-imports
python scripts/sync_spec_data.py --check
```

CI runs the tests on Python 3.10, 3.11, 3.12 and 3.13. If you can, run them on the oldest and newest you have; the code must not use syntax or standard-library features newer than 3.10.

Keep each pull request to one logical change, and describe what changed and why. If the change alters behaviour (a check starts failing, a severity changes), say so explicitly in the description.

## How the project is laid out

| Path | What it is |
| --- | --- |
| `src/upload_sentinel/validators/` | One module per control (extension, content type, size, filename, magic bytes, content) |
| `src/upload_sentinel/core.py` | `UploadSentinel`, which runs the validators in order and combines the findings |
| `src/upload_sentinel/policy.py` | Strict parsing of YAML/JSON policy files |
| `src/upload_sentinel/server.py`, `cli.py` | The HTTP service and the command line |
| `spec/SPEC.md` | The normative description of the behaviour |
| `spec/data/*.json` | Shared data tables: dangerous extensions, signatures, MIME types, reserved names, limits |
| `spec/policy.schema.json` | JSON Schema for policy files |
| `spec/vectors/` | The conformance vectors: exact expected findings for ~200 inputs |
| `tests/` | Unit tests plus the conformance runner |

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

   The expectations are produced by the current implementation, so **read the diff of `spec/vectors/` line by line**. A regenerated vector that now says `pass` where it used to say `fail` is exactly the kind of regression the corpus exists to catch.

3. **Policy changes update the schema.** `tests/test_policy_schema.py` checks that the Python parser and `spec/policy.schema.json` accept and reject exactly the same documents.

## What a good change looks like

- **Fail closed.** When a file can't be inspected (too large, malformed archive, unexpected encoding), the result should be a failing finding, not a silent pass.
- **Add a test for every bypass you close**, and a vector when the behaviour is part of the spec. Test the *hostile* input: the odd filename, the polyglot, the truncated archive.
- **Be careful with text handling.** Filenames are untrusted. Use the helpers in `textutil.py` (ASCII-only case folding, basename on both `/` and `\`, byte length) rather than `str.lower()`, `pathlib` or `os.path`, whose behaviour differs by platform and Unicode version. The reasons are written up in the spec.
- **Don't write uploaded content to disk.** Validators work on bytes in memory.
- **New dependencies need a reason.** The core library has few dependencies on purpose. Heavy or optional ones belong in an extra (like `serve` or `image`).
- **Severity matters.** A result fails only on a CRITICAL or HIGH finding. Think about which one a new check should be, and say why in the pull request.

## Style

`ruff` enforces formatting, import order and a set of lint rules (including the `flake8-bandit` security rules); `mypy` runs in strict mode. Line length is 100. Public functions need type annotations and short docstrings that say what they guarantee, not how they work.

## Pull request review

A maintainer will review your change. Expect questions about edge cases, especially for anything touching the validators. Please keep your branch up to date by merging `main` rather than rebasing once review has started, and don't force-push over review comments.

## License

By contributing you agree that your contributions are licensed under the project's [MIT License](LICENSE).
