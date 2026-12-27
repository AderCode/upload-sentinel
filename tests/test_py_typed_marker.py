"""The package says it is typed (the ``Typing :: Typed`` classifier), so it ships the
``py.typed`` marker that makes type checkers read its annotations (PEP 561)."""

from __future__ import annotations

import tomllib
from importlib import resources
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_marker_is_in_the_package_and_in_its_package_data() -> None:
    assert resources.files("upload_sentinel").joinpath("py.typed").is_file()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "Typing :: Typed" in project["project"]["classifiers"]
    assert "py.typed" in project["tool"]["setuptools"]["package-data"]["upload_sentinel"]
