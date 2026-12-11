"""Reserved device names and over-long names fail the upload (high)."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".txt"])


def _finding(result, check):
    return next(f for f in result.findings if f.check == check)


@pytest.mark.parametrize(
    "name", ["CON.txt", "nul.txt", "Lpt1.txt", "COM9.tar.txt", "aux .txt", "com¹.txt", "LPT³.txt"]
)
def test_reserved_device_name_fails(name):
    result = S.validate_bytes(b"hello", name)
    assert not result.passed
    f = _finding(result, "reserved_name")
    assert not f.passed and f.severity.value == "high"


def test_over_long_name_fails():
    result = S.validate_bytes(b"hello", "a" * 252 + ".txt")  # 256 bytes
    assert not result.passed
    f = _finding(result, "filename_length")
    assert not f.passed and f.severity.value == "high"


def test_length_counts_bytes_not_characters():
    result = S.validate_bytes(b"hello", "é" * 126 + ".txt")  # 126 chars x 2 bytes + 4 = 256
    assert _finding(result, "filename_length").severity.value == "high"


def test_exactly_at_the_limit_passes():
    assert S.validate_bytes(b"hello", "a" * 251 + ".txt").passed  # 255 bytes


def test_names_that_only_start_like_a_device_pass():
    assert S.validate_bytes(b"hello", "console.txt").passed
    assert S.validate_bytes(b"hello", "COM10.txt").passed


def test_a_larger_limit_still_accepts_long_names():
    s = UploadSentinel(allowed_extensions=[".txt"], max_filename_length=1024)
    assert s.validate_bytes(b"hello", "a" * 400 + ".txt").passed
