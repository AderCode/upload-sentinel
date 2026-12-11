"""scripts/review_vectors.py must surface every change that could hide a bypass."""

from __future__ import annotations

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "review_vectors", Path(__file__).resolve().parent.parent / "scripts" / "review_vectors.py"
)
rv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rv)


def case(passed, *findings):
    return {
        "expect": {
            "passed": passed,
            "findings": [{"check": c, "passed": p, "severity": s} for c, p, s in findings],
        }
    }


OLD = {
    "a/flips_to_pass": case(False, ("x", False, "high")),
    "a/loses_failing": case(False, ("x", False, "high"), ("y", False, "high")),
    "a/flips_to_fail": case(True, ("x", True, "info")),
    "a/gains": case(True, ("x", True, "info")),
    "a/removed": case(False, ("x", False, "high")),
}
NEW = {
    "a/flips_to_pass": case(True, ("x", True, "info")),
    "a/loses_failing": case(False, ("x", False, "high")),
    "a/flips_to_fail": case(False, ("x", False, "high")),
    "a/gains": case(True, ("x", True, "info"), ("z", True, "info")),
    "a/added": case(False, ("x", False, "high")),
}


def test_compare_finds_everything():
    r = rv.compare(OLD, NEW)
    assert r["toward_pass"] == ["a/flips_to_pass"]
    assert r["toward_fail"] == ["a/flips_to_fail"]
    assert ("a/loses_failing", ("y", False, "high")) in r["lost_failing"]
    assert r["removed"] == ["a/removed"] and r["added"] == ["a/added"]
    assert r["gained"][("z", True, "info")] == 1


def test_render_puts_risky_changes_first():
    text = rv.render(rv.compare(OLD, NEW))
    risky, other = text.split("**Other changes:**")
    for cid in ("a/flips_to_pass", "a/loses_failing", "a/removed"):
        assert cid in risky
    assert "a/flips_to_fail" in other


def test_render_says_when_nothing_moved_toward_passing():
    text = rv.render(rv.compare(OLD, OLD))
    assert "Nothing moved toward passing" in text and "- none" in text


def test_a_failing_finding_raised_in_severity_is_not_reported_as_lost():
    old = {"a/x": case(True, ("name", False, "medium"))}
    new = {"a/x": case(False, ("name", False, "high"))}
    r = rv.compare(old, new)
    assert r["lost_failing"] == [] and r["raised"] == [("a/x", ("name", False, "medium"), "high")]
    text = rv.render(r)
    assert "Nothing moved toward passing" in text and "severity raised" in text


def test_a_failing_finding_lowered_in_severity_still_needs_a_reason():
    old = {"a/x": case(False, ("name", False, "high"))}
    new = {"a/x": case(True, ("name", False, "medium"))}
    r = rv.compare(old, new)
    assert r["lost_failing"] == [("a/x", ("name", False, "high"))]
    assert r["toward_pass"] == ["a/x"]
