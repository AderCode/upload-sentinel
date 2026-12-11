"""The Python versions CI tests and the versions pyproject.toml lists as supported must agree."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _ci_versions() -> list[str]:
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    return [str(v) for v in ci["jobs"]["test"]["strategy"]["matrix"]["python-version"]]


def _classifier_versions() -> list[str]:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    return re.findall(r'"Programming Language :: Python :: (3\.\d+)"', text)


def _key(version: str) -> tuple[int, int]:
    major, minor = version.split(".")
    return int(major), int(minor)


def test_ci_matrix_matches_classifiers() -> None:
    assert sorted(_ci_versions(), key=_key) == sorted(_classifier_versions(), key=_key)


def test_supported_versions_have_no_gaps_and_start_at_requires_python() -> None:
    versions = sorted(_classifier_versions(), key=_key)
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    minimum = re.search(r'requires-python = ">=(3\.\d+)"', text)
    assert minimum is not None
    assert versions[0] == minimum.group(1)
    minors = [_key(v)[1] for v in versions]
    assert minors == list(range(minors[0], minors[-1] + 1))
