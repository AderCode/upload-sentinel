"""Tests for file size validation — OWASP Upload and Download Limits."""

from __future__ import annotations

import pytest

from upload_sentinel.models import UploadInput
from upload_sentinel.validators.file_size import FileSizeValidator, format_size, parse_size


class TestParseSize:
    def test_megabytes(self):
        assert parse_size("10MB") == 10 * 1024 * 1024

    def test_kilobytes(self):
        assert parse_size("500KB") == 500 * 1024

    def test_gigabytes(self):
        assert parse_size("1GB") == 1024**3

    def test_bytes_string(self):
        assert parse_size("1024") == 1024

    def test_bytes_int(self):
        assert parse_size(1024) == 1024

    def test_case_insensitive(self):
        assert parse_size("10mb") == 10 * 1024 * 1024

    def test_with_spaces(self):
        assert parse_size("10 MB") == 10 * 1024 * 1024

    def test_invalid_format(self):
        with pytest.raises(ValueError):
            parse_size("ten megabytes")


class TestFormatSize:
    def test_bytes(self):
        assert format_size(500) == "500 B"

    def test_kilobytes(self):
        assert format_size(1024) == "1.0 KB"

    def test_megabytes(self):
        assert format_size(10 * 1024 * 1024) == "10.0 MB"


class TestFileSizeValidator:
    def test_under_limit_passes(self, tmp_file):
        f = tmp_file("small.pdf", b"x" * 100)
        validator = FileSizeValidator(max_size="1MB")
        findings = validator.validate(UploadInput.from_path(f))
        size_finding = next(f for f in findings if f.check == "file_size")
        assert size_finding.passed

    def test_over_limit_fails(self, tmp_file):
        f = tmp_file("large.pdf", b"x" * (2 * 1024 * 1024))
        validator = FileSizeValidator(max_size="1MB")
        findings = validator.validate(UploadInput.from_path(f))
        size_finding = next(f for f in findings if f.check == "file_size")
        assert not size_finding.passed
        assert size_finding.severity.value == "high"

    def test_empty_file_flagged(self, tmp_file):
        f = tmp_file("empty.pdf", b"")
        validator = FileSizeValidator(max_size="1MB")
        findings = validator.validate(UploadInput.from_path(f))
        empty_finding = next(f for f in findings if f.check == "file_size_empty")
        assert not empty_finding.passed


def test_empty_file_fails_overall(tmp_file):
    from upload_sentinel.core import UploadSentinel

    result = UploadSentinel(max_file_size="1MB", check_magic_bytes=False).validate(
        tmp_file("empty.txt", b"")
    )
    assert not result.passed
