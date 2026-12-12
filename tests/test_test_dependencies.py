"""In CI, every optional library the tests use must be installed, so no test skips quietly.

Locally a missing library only skips the tests that need it. In CI (``CI`` is set, as on
GitHub Actions) a skip would hide a broken install, so this fails instead.
"""

from __future__ import annotations

import importlib
import os

import pytest

# Import names of the libraries the dev extra installs for tests.
TEST_LIBRARIES = [
    "PIL",
    "fastapi",
    "uvicorn",
    "multipart",
    "httpx2",
    "jsonschema",
    "hypothesis",
    "yara",
    "rich",
    "pikepdf",
    "reportlab",
    "docx",
    "openpyxl",
    "pptx",
    "odf",
    "flask",
]


@pytest.mark.skipif(not os.environ.get("CI"), reason="only enforced in CI")
@pytest.mark.parametrize("name", TEST_LIBRARIES)
def test_library_is_installed_in_ci(name):
    importlib.import_module(name)
