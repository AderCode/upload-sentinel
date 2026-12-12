"""The PR description check accepts a filled-in Abuse review section and rejects the rest."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parent.parent / ".github/workflows/pr-description.yml"


def run_check(body: str) -> int:
    step = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["abuse-review"]["steps"][0]
    env = {**os.environ, "PR_BODY": body}
    return subprocess.run(
        [sys.executable, "-c", step["run"]], env=env, capture_output=True
    ).returncode


FILLED = (
    "## What and why\n\nx\n\n## Abuse review\n\n"
    "Timed the worst input at 1 and 2 MB: 0.1 s and 0.2 s.\n\n## Notes\n"
)


def test_a_filled_in_section_passes():
    assert run_check(FILLED) == 0


@pytest.mark.parametrize(
    "body",
    [
        "",
        "## What and why\n\nx\n",
        "## Abuse review\n\n<!-- Required; CI checks this section. A long hint. -->\n\n## Notes\n",
        "## Abuse review\n\nnone\n\n## Notes for reviewers\n\nlots of text outside the section\n",
    ],
)
def test_a_missing_or_empty_section_fails(body):
    assert run_check(body) == 1


def test_the_body_is_never_part_of_the_script():
    assert (
        "${{"
        not in yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["abuse-review"][
            "steps"
        ][0]["run"]
    )


def test_a_hostile_description_is_checked_quickly():
    import time

    start = time.perf_counter()
    assert run_check("<!--" * 10_000 + "## Abuse review\n" * 1_500) == 1  # GitHub caps at 65,536
    assert time.perf_counter() - start < 5
