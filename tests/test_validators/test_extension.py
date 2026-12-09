"""Tests for extension validation — OWASP Extension Validation."""

from __future__ import annotations

from upload_sentinel.models import UploadInput
from upload_sentinel.validators.extension import ExtensionValidator


class TestExtensionAllowlist:
    """Test allowlist mode (OWASP-recommended)."""

    def test_allowed_extension_passes(self, tmp_file):
        f = tmp_file("test.pdf")
        validator = ExtensionValidator(allowed=[".pdf", ".png", ".jpg"])
        findings = validator.validate(UploadInput.from_path(f))
        allowlist_finding = next(f for f in findings if f.check == "extension_allowlist")
        assert allowlist_finding.passed

    def test_disallowed_extension_fails(self, tmp_file):
        f = tmp_file("test.exe")
        validator = ExtensionValidator(allowed=[".pdf", ".png", ".jpg"])
        findings = validator.validate(UploadInput.from_path(f))
        allowlist_finding = next(f for f in findings if f.check == "extension_allowlist")
        assert not allowlist_finding.passed
        assert allowlist_finding.severity.value == "critical"

    def test_case_insensitive(self, tmp_file):
        f = tmp_file("test.PDF")
        validator = ExtensionValidator(allowed=[".pdf"])
        findings = validator.validate(UploadInput.from_path(f))
        allowlist_finding = next(f for f in findings if f.check == "extension_allowlist")
        assert allowlist_finding.passed

    def test_no_extension_fails(self, tmp_file):
        f = tmp_file("Makefile")
        validator = ExtensionValidator(allowed=[".pdf", ".txt"])
        findings = validator.validate(UploadInput.from_path(f))
        allowlist_finding = next(f for f in findings if f.check == "extension_allowlist")
        assert not allowlist_finding.passed


class TestDoubleExtension:
    """Test double extension detection."""

    def test_double_extension_with_dangerous(self, tmp_file):
        f = tmp_file("file.php.jpg")
        validator = ExtensionValidator(allowed=[".jpg"], check_double_extensions=True)
        findings = validator.validate(UploadInput.from_path(f))
        double_ext = next(f for f in findings if f.check == "double_extension")
        assert not double_ext.passed
        assert double_ext.severity.value == "critical"

    def test_double_extension_safe(self, tmp_file):
        f = tmp_file("file.backup.pdf")
        validator = ExtensionValidator(allowed=[".pdf"], check_double_extensions=True)
        findings = validator.validate(UploadInput.from_path(f))
        double_ext = next(f for f in findings if f.check == "double_extension")
        assert double_ext.passed

    def test_single_extension_passes(self, tmp_file):
        f = tmp_file("file.pdf")
        validator = ExtensionValidator(allowed=[".pdf"], check_double_extensions=True)
        findings = validator.validate(UploadInput.from_path(f))
        double_ext = next(f for f in findings if f.check == "double_extension")
        assert double_ext.passed


class TestNullByte:
    """Test null-byte injection detection."""

    def test_null_byte_detected(self, tmp_file):
        f = tmp_file("file.php%00.jpg")
        validator = ExtensionValidator(allowed=[".jpg"], check_null_bytes=True)
        findings = validator.validate(UploadInput.from_path(f))
        null_byte = next(f for f in findings if f.check == "null_byte_injection")
        assert not null_byte.passed
        assert null_byte.severity.value == "critical"

    def test_clean_filename_passes(self, tmp_file):
        f = tmp_file("clean_file.jpg")
        validator = ExtensionValidator(allowed=[".jpg"], check_null_bytes=True)
        findings = validator.validate(UploadInput.from_path(f))
        null_byte = next(f for f in findings if f.check == "null_byte_injection")
        assert null_byte.passed
