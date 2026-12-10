"""Asking for image rewriting without Pillow must stop start-up, not pass uploads unchecked.

Before, a missing Pillow produced a LOW finding per image, so the upload still passed without
the check the policy asked for. A missing dependency is a configuration problem, like a broken
YARA rule set, and is reported when the sentinel is built.
"""

from __future__ import annotations

import sys

import pytest
from click.testing import CliRunner

from upload_sentinel import Policy, UploadSentinel
from upload_sentinel.cli import main
from upload_sentinel.validators.content import ContentValidator


@pytest.fixture
def no_pillow(monkeypatch):
    monkeypatch.setitem(sys.modules, "PIL", None)  # makes "import PIL" raise ImportError


def test_the_library_refuses(no_pillow):
    with pytest.raises(ImportError, match="Pillow"):
        UploadSentinel(rewrite_images=True)


def test_the_validator_refuses(no_pillow):
    with pytest.raises(ImportError, match="Pillow"):
        ContentValidator(rewrite_images=True)


def test_a_policy_refuses(no_pillow):
    policy = Policy.from_yaml("rules:\n  content:\n    rewrite_images: true\n")
    with pytest.raises(ImportError, match="Pillow"):
        UploadSentinel.from_policy(policy)


def test_the_cli_shows_a_clean_error(no_pillow, tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text("rules:\n  content:\n    rewrite_images: true\n")
    f = tmp_path / "a.png"
    f.write_bytes(b"\x89PNG\r\n\x1a\n")
    result = CliRunner().invoke(main, ["scan", "-p", str(policy), str(f)])
    assert result.exit_code != 0
    assert "Pillow" in result.output and "Traceback" not in result.output


def test_without_rewriting_pillow_is_not_needed(no_pillow):
    UploadSentinel(rewrite_images=False)
