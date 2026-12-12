<!-- Keep these four sections, in this order: CI checks them. Add your own sections after them if you like. -->

## What and why

<!-- One logical change. What does it do, and why? Call out any behaviour change (a check now fails, a severity changed). -->

## Checklist

- [ ] This pull request is small and does one thing (see [CONTRIBUTING.md](../CONTRIBUTING.md#keep-pull-requests-small)); anything large is split up
- [ ] I have read and understand every line, whether or not a tool helped write it (see [Using AI tools](../CONTRIBUTING.md#using-ai-tools))
- [ ] Tests, `ruff`, `mypy` and `python scripts/sync_spec_data.py --check` pass locally
- [ ] New tests fail without the change; I checked
- [ ] I tried to abuse the change and wrote up what I measured under **Abuse review** below
- [ ] If behaviour changed, I updated `spec/SPEC.md` and the cases in `scripts/gen_vectors.py`, and regenerated `spec/vectors/`
- [ ] If `spec/vectors/` changed, the output of `python scripts/review_vectors.py` is below, with a reason for everything under "Needs a reason"

## Abuse review

<!-- Required; CI checks this section is filled in. How could someone use this change to get a file through, make a scan slow, use a lot of memory, crash it, or learn something? What did you try and measure? See CONTRIBUTING.md, Abuse review. If you found a problem in a released version, do not describe it here: use a draft security advisory. -->

## Notes for reviewers

<!-- Where to look hardest, anything you are unsure about, and what you checked by hand. -->

<!-- If spec/vectors/ changed, paste `python scripts/review_vectors.py` here. -->

<!-- Your own sections, if any, go here. -->
