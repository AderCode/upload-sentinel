"""Asking for block_active_content without pikepdf stops start-up, as rewrite_images does
without Pillow: a requested check that cannot run must never let uploads pass unchecked."""

from __future__ import annotations

import sys

import pytest
from click.testing import CliRunner

from upload_sentinel import Policy, UploadSentinel
from upload_sentinel.cli import main
from upload_sentinel.validators.content import ContentValidator

POLICY = "rules:\n  content:\n    block_active_content: true\n"


@pytest.fixture
def no_pikepdf(monkeypatch):
    monkeypatch.setitem(sys.modules, "pikepdf", None)  # makes "import pikepdf" raise ImportError


def test_the_library_refuses(no_pikepdf):
    with pytest.raises(ImportError, match=r"upload-sentinel\[pdf\]"):
        UploadSentinel(block_active_content=True)


def test_the_validator_refuses(no_pikepdf):
    with pytest.raises(ImportError, match="pikepdf"):
        ContentValidator(block_active_content=True)


def test_a_policy_refuses(no_pikepdf):
    with pytest.raises(ImportError, match="pikepdf"):
        UploadSentinel.from_policy(Policy.from_yaml(POLICY))


def test_the_cli_shows_a_clean_error(no_pikepdf, tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text(POLICY)
    f = tmp_path / "a.pdf"
    f.write_bytes(b"%PDF-1.4\n")
    result = CliRunner().invoke(main, ["scan", "-p", str(policy), str(f)])
    assert result.exit_code != 0
    assert "pikepdf" in result.output and "Traceback" not in result.output


def test_without_the_option_pikepdf_is_not_needed(no_pikepdf):
    UploadSentinel(block_active_content=False)


def test_the_extra_and_the_image_declare_pikepdf():
    import tomllib
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    extras = tomllib.loads((root / "pyproject.toml").read_text())["project"][
        "optional-dependencies"
    ]
    assert any(d.startswith("pikepdf") for d in extras["pdf"])
    assert "pdf" in (root / "Dockerfile").read_text().split('pip install ".[')[1].split("]")[0]
