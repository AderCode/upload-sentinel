"""Public API cleanups before 1.0."""

from __future__ import annotations

from upload_sentinel import UploadInput, UploadSentinel
from upload_sentinel.sanitizers import generate_filename, rewrite_image, sanitize_filename
from upload_sentinel.validators.filename import FilenameValidator


def test_result_has_no_score():
    # It counted passing INFO findings, so a failing file could still show "13/14".
    result = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"x", "CON.txt")
    assert not result.passed
    assert "score" not in result.to_dict()
    assert not hasattr(result, "score")


def test_upload_input_is_exported_for_validate_upload():
    result = UploadSentinel(allowed_extensions=[".txt"]).validate_upload(UploadInput("a.txt", b"x"))
    assert result.passed


def test_sanitizers_are_exported_from_the_package():
    assert sanitize_filename("../a.txt") and generate_filename("a.txt").endswith(".txt")
    assert callable(rewrite_image)


def test_generate_safe_name_duplicate_is_gone():
    assert not hasattr(FilenameValidator, "generate_safe_name")
