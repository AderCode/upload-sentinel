---
name: change-behaviour
description: Use when adding or changing a validation check, severity, data table, or policy option in upload-sentinel. Walks through the spec-first, test-first workflow so the data, spec, vectors and tests stay consistent. Use for "add a check", "fix this bypass", "change this severity".
---

# Changing what a validator does

The spec (`spec/SPEC.md`), the shared data (`spec/data/*.json`) and the conformance vectors (`spec/vectors/`) are the source of truth; Python is the reference implementation. Work in this order, in a small branch (see `/pre-pr` for the size limit).

1. **Write the hostile input first.** A failing unit test in `tests/` using the awkward real-world input (odd filename, polyglot, truncated or malformed archive, unexpected encoding). Run it and watch it fail for the right reason.
2. **Fail closed.** If the file cannot be inspected, the result is a failing finding, never a silent pass. Untrusted filenames go through the helpers in `src/upload_sentinel/textutil.py` (ASCII-only case folding, basename on `/` and `\`, byte length), not `str.lower()`, `pathlib` or `os.path`. Never write uploaded content to disk; validators work on bytes.
3. **Data before code.** Tables (extensions, signatures, MIME map, reserved names, limits, scan patterns) live in `spec/data/*.json`. Edit there, then run `python scripts/sync_spec_data.py` to copy into `src/upload_sentinel/_data/`.
4. **Pick the severity deliberately.** A result fails only on CRITICAL or HIGH. State why in the PR description.
5. **Implement** in `src/upload_sentinel/validators/` (or `policy.py` plus `spec/policy.schema.json` for a policy option; `tests/test_policy_schema.py` checks the parser and schema agree).
6. **Update `spec/SPEC.md`** for every observable change: finding names, severities, ordering.
7. **Add vector cases** in `scripts/gen_vectors.py`, one per hostile input and one per boundary, then `python scripts/gen_vectors.py --table` and review with `/review-vectors`.
8. **User-visible?** Update the README detection table.
9. Run the full checks from `/pre-pr`, then open the PR. Say in the description that behaviour changed.
