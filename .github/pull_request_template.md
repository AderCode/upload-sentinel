## What and why

<!-- One logical change. What does it do, and why? Call out any behaviour change (a check now fails, a severity changed). -->

## Checklist

- [ ] This pull request is small and does one thing (see [CONTRIBUTING.md](../CONTRIBUTING.md#keep-pull-requests-small)); anything large is split up
- [ ] I have read and understand every line, whether or not a tool helped write it (see [Using AI tools](../CONTRIBUTING.md#using-ai-tools))
- [ ] Tests, `ruff`, `mypy` and `python scripts/sync_spec_data.py --check` pass locally
- [ ] New tests fail without the change; I checked
- [ ] If behaviour changed, I updated `spec/SPEC.md` and the cases in `scripts/gen_vectors.py`, and regenerated `spec/vectors/`
- [ ] If `spec/vectors/` changed, the output of `python scripts/review_vectors.py` is below, with a reason for everything under "Needs a reason"

## Notes for reviewers

<!-- Where to look hardest, anything you are unsure about, and what you checked by hand. -->

<!-- If spec/vectors/ changed, paste `python scripts/review_vectors.py` here. -->
