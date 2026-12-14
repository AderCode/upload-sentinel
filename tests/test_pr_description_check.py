"""The PR description check enforces the template's outline and allows extra sections."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.timing import assert_quick

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/pr-description.yml"
TEMPLATE = ROOT / ".github/pull_request_template.md"


def step() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["pr-description"]["steps"][
        0
    ]


def run_check(body: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PR_BODY": body}
    return subprocess.run(
        [sys.executable, "-c", step()["run"]], env=env, capture_output=True, text=True
    )


def filled(template: str = "") -> str:
    """The template with What and why and Abuse review written in."""
    body = template or TEMPLATE.read_text(encoding="utf-8")
    body = body.replace("## What and why\n", "## What and why\n\nAdds a check for something.\n", 1)
    return body.replace(
        "## Abuse review\n",
        "## Abuse review\n\nTimed the worst input at 1 and 2 MB: 0.1 s and 0.2 s.\n",
        1,
    )


def test_the_template_as_written_fails():
    assert run_check(TEMPLATE.read_text(encoding="utf-8")).returncode == 1


def test_the_filled_in_template_passes():
    assert run_check(filled()).returncode == 0


def test_extra_sections_after_the_template_are_allowed():
    body = filled() + "\n## Vector review\n\nNothing moved toward passing.\n\n## Screenshots\n\nx\n"
    assert run_check(body).returncode == 0


def test_ticked_boxes_are_fine():
    assert run_check(filled().replace("- [ ]", "- [x]")).returncode == 0


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda b: b.replace("## Notes for reviewers", "## Notes"), "missing section"),
        (lambda b: b.replace("## Checklist", "## Things"), "missing section"),
        (lambda b: b.replace("Adds a check for something.", ""), "What And Why"),
        (
            lambda b: b.replace("Timed the worst input at 1 and 2 MB: 0.1 s and 0.2 s.", "none"),
            "Abuse Review",
        ),
        (lambda b: re.sub(r"- \[ \] .*\n", "", b, count=2), "checklist items"),
    ],
)
def test_breaking_the_outline_fails(change, message):
    result = run_check(change(filled()))
    assert result.returncode == 1
    assert message in result.stdout


def test_the_template_sections_must_stay_in_order():
    body = filled()
    abuse = body[body.index("## Abuse review") : body.index("## Notes for reviewers")]
    moved = body.replace(abuse, "").replace("## What and why", abuse + "## What and why")
    assert "order" in run_check(moved).stdout


def test_the_checklist_count_matches_the_template():
    items = re.findall(r"^- \[ \] ", TEMPLATE.read_text(encoding="utf-8"), flags=re.M)
    assert f"CHECKLIST_ITEMS = {len(items)}" in step()["run"]


def test_the_body_is_never_part_of_the_script():
    assert "${{" not in step()["run"]


def test_a_hostile_description_is_checked_quickly():
    body = "<!--" * 8_000 + "## Abuse review\n" * 1_000 + "## x\n" * 1_000  # GitHub caps at 65,536
    assert run_check(body).returncode == 1
    assert_quick(run_check, body, limit=1, wall=True)  # a new Python process: about 0.03 s
