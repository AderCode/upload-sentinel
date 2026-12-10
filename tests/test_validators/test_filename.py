"""Tests for filename validation — OWASP Filename Safety."""

from __future__ import annotations

import pytest

from upload_sentinel.models import UploadInput
from upload_sentinel.validators.filename import FilenameValidator


class TestPathTraversal:
    def test_dot_dot_slash(self, tmp_file):
        f = tmp_file("..%2f..%2fetc%2fpasswd")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        traversal = next(f for f in findings if f.check == "path_traversal")
        assert not traversal.passed
        assert traversal.severity.value == "critical"

    def test_clean_name(self, tmp_file):
        f = tmp_file("report-2024.pdf")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        traversal = next(f for f in findings if f.check == "path_traversal")
        assert traversal.passed


class TestDangerousChars:
    def test_angle_brackets(self):
        # Built in memory: Windows cannot create a file with this name on disk.
        validator = FilenameValidator()
        findings = validator.validate(UploadInput("file<script>.txt", b"x"))
        chars = next(f for f in findings if f.check == "dangerous_characters")
        assert not chars.passed

    def test_pipe_char(self):
        # Built in memory: Windows cannot create a file with this name on disk.
        validator = FilenameValidator()
        findings = validator.validate(UploadInput("file|cmd.txt", b"x"))
        chars = next(f for f in findings if f.check == "dangerous_characters")
        assert not chars.passed

    def test_clean_chars(self, tmp_file):
        f = tmp_file("my-report_2024.pdf")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        chars = next(f for f in findings if f.check == "dangerous_characters")
        assert chars.passed


class TestFilenameLength:
    def test_long_name_fails(self, tmp_path):
        # Create with a short name, then validate with a long name via validate_bytes path
        short_path = tmp_path / "short.pdf"
        short_path.write_bytes(b"test")
        # Rename to a name that's long but within OS limits (200 chars)
        long_name = "a" * 200 + ".pdf"
        long_path = tmp_path / long_name
        short_path.rename(long_path)
        validator = FilenameValidator(max_length=100)
        findings = validator.validate(UploadInput.from_path(long_path))
        length = next(f for f in findings if f.check == "filename_length")
        assert not length.passed

    def test_normal_name_passes(self, tmp_file):
        f = tmp_file("normal.pdf")
        validator = FilenameValidator(max_length=255)
        findings = validator.validate(UploadInput.from_path(f))
        length = next(f for f in findings if f.check == "filename_length")
        assert length.passed


class TestLeadingTrailing:
    def test_leading_dot(self, tmp_file):
        f = tmp_file(".hidden.pdf")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        fmt = next(f for f in findings if f.check == "filename_format")
        assert not fmt.passed

    def test_leading_hyphen(self, tmp_file):
        f = tmp_file("-flag.txt")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        fmt = next(f for f in findings if f.check == "filename_format")
        assert not fmt.passed


class TestReservedNames:
    def test_con_reserved(self, tmp_file):
        f = tmp_file("CON.txt")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        reserved = next(f for f in findings if f.check == "reserved_name")
        assert not reserved.passed

    def test_normal_name_passes(self, tmp_file):
        f = tmp_file("myfile.txt")
        validator = FilenameValidator()
        findings = validator.validate(UploadInput.from_path(f))
        reserved = next(f for f in findings if f.check == "reserved_name")
        assert reserved.passed


class TestGenerateSafeName:
    def test_preserves_extension(self):
        safe = FilenameValidator.generate_safe_name("dangerous<>.pdf")
        assert safe.endswith(".pdf")
        assert len(safe) == 36  # 32 hex chars + .pdf

    def test_unique_names(self):
        name1 = FilenameValidator.generate_safe_name("test.pdf")
        name2 = FilenameValidator.generate_safe_name("test.pdf")
        assert name1 != name2


def test_findings_name_the_cheat_sheet_section():
    # The OWASP File Upload Cheat Sheet's heading is "Filename Safety".
    findings = FilenameValidator().validate(UploadInput("a.txt", b"x"))
    assert {f.owasp_reference for f in findings} == {"Filename Safety"}


class TestGenerateSafeNameIsSafe:
    """generate_safe_name must give the same guarantees as sanitizers.generate_filename."""

    @pytest.mark.parametrize("original", ["a.p<hp", 'a.p"x', "a.\x1b[2J", "x." + "b" * 300])
    def test_an_unsafe_extension_is_dropped(self, original):
        name = FilenameValidator.generate_safe_name(original)
        assert "." not in name and len(name) == 32

    def test_a_plain_extension_is_kept_lowercased(self):
        assert FilenameValidator.generate_safe_name("Report.PDF").endswith(".pdf")
