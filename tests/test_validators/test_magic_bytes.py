"""Tests for magic bytes validation — OWASP File Signature Validation."""

from __future__ import annotations

from upload_sentinel.models import UploadInput
from upload_sentinel.validators.magic_bytes import MagicBytesValidator


class TestMagicBytes:
    """Test file signature validation."""

    def test_valid_png(self, png_file):
        validator = MagicBytesValidator()
        findings = validator.validate(UploadInput.from_path(png_file))
        magic = next(f for f in findings if f.check == "magic_bytes")
        assert magic.passed

    def test_valid_jpeg(self, jpeg_file):
        validator = MagicBytesValidator()
        findings = validator.validate(UploadInput.from_path(jpeg_file))
        magic = next(f for f in findings if f.check == "magic_bytes")
        assert magic.passed

    def test_valid_pdf(self, pdf_file):
        validator = MagicBytesValidator()
        findings = validator.validate(UploadInput.from_path(pdf_file))
        magic = next(f for f in findings if f.check == "magic_bytes")
        assert magic.passed

    def test_spoofed_extension_fails(self, fake_png):
        """A .png file containing PHP code should fail magic bytes check."""
        validator = MagicBytesValidator()
        findings = validator.validate(UploadInput.from_path(fake_png))
        magic = next(f for f in findings if f.check == "magic_bytes")
        assert not magic.passed
        assert magic.severity.value == "high"

    def test_unknown_extension_passes(self, tmp_file):
        """Unknown extensions should pass with a low-severity note."""
        f = tmp_file("data.customext", b"some data")
        validator = MagicBytesValidator()
        findings = validator.validate(UploadInput.from_path(f))
        magic = next(f for f in findings if f.check == "magic_bytes")
        assert magic.passed
        assert magic.severity.value == "low"

    def test_empty_file_fails(self, tmp_file):
        f = tmp_file("empty.png", b"")
        validator = MagicBytesValidator()
        findings = validator.validate(UploadInput.from_path(f))
        magic = next(f for f in findings if f.check == "magic_bytes")
        assert not magic.passed


class TestRiffFormTypes:
    def _check(self, tmp_path, name, header):
        p = tmp_path / name
        p.write_bytes(header + b"\x00" * 64)
        findings = MagicBytesValidator().validate(UploadInput.from_path(p))
        return next(f for f in findings if f.check == "magic_bytes")

    def test_riff_forms_match_their_extension(self, tmp_path):
        assert self._check(tmp_path, "a.webp", b"RIFF\x10\x00\x00\x00WEBP").passed
        assert self._check(tmp_path, "a.wav", b"RIFF\x10\x00\x00\x00WAVE").passed
        assert self._check(tmp_path, "a.avi", b"RIFF\x10\x00\x00\x00AVI ").passed

    def test_riff_wrong_form_type_fails(self, tmp_path):
        assert not self._check(tmp_path, "a.webp", b"RIFF\x10\x00\x00\x00WAVE").passed
        assert not self._check(tmp_path, "a.wav", b"RIFF\x10\x00\x00\x00AVI ").passed
