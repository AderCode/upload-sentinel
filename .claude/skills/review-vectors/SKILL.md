---
name: review-vectors
description: Regenerate the conformance vectors and review the spec/vectors diff case by case. Use after changing scripts/gen_vectors.py, spec/SPEC.md, a validator, or spec/data, and before committing any change under spec/vectors/.
---

# Reviewing conformance vectors

The expectations in `spec/vectors/*.json` are produced by the current Python implementation, so a regenerated vector approves whatever the code now does. Your job is to be the independent check.

1. Regenerate, then summarise the changes against the base branch:
   ```bash
   python scripts/gen_vectors.py --table
   python scripts/review_vectors.py
   ```
   The summary lists first what needs a reason (cases that moved toward passing, failing findings that disappeared, removed cases), then the rest. Read the JSON diff only for the cases it names.
2. For **every changed or new case**, decide from the spec (not from the code) whether the new expectation is right. Build a short table: case id, old result, new result, verdict.
3. Red flags that need an explicit written justification:
   - any case that moved from failing to passing (a possible bypass),
   - a severity that went down, or a CRITICAL/HIGH finding that disappeared,
   - a hostile-input case that now passes,
   - churn in cases unrelated to the change you intended.
4. Every new hostile case must actually fail with the finding you expect, at the severity the spec gives; every new benign case must pass.
5. Case descriptions say what the case demonstrates. Fix vague ones in `scripts/gen_vectors.py`, not in the JSON.
6. Run `pytest tests/test_conformance.py` and confirm it passes against the regenerated files.
7. Put the summary in the pull request description, with a reason for every item under "Needs a reason". Report the table and any unresolved doubts to the user. If you are unsure whether a changed expectation is right, say so rather than committing it.
