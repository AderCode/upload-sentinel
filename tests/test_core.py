"""Integration tests for the UploadSentinel core engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from upload_sentinel.core import UploadSentinel


class TestUploadSentinel:
    def test_valid_pdf_passes(self, pdf_file):
        sentinel = UploadSentinel(
            allowed_extensions=[".pdf"],
            max_file_size="10MB",
            check_magic_bytes=True,
            check_filename=True,
        )
        result = sentinel.validate(pdf_file)
        assert result.passed
        assert result.filename == "test.pdf"

    def test_spoofed_extension_fails(self, fake_png):
        sentinel = UploadSentinel(
            allowed_extensions=[".png"],
            max_file_size="10MB",
            check_magic_bytes=True,
        )
        result = sentinel.validate(fake_png)
        assert not result.passed

    def test_wrong_extension_fails(self, pdf_file):
        sentinel = UploadSentinel(
            allowed_extensions=[".png", ".jpg"],
            max_file_size="10MB",
        )
        result = sentinel.validate(pdf_file)
        assert not result.passed

    def test_from_policy(self, policy_file, pdf_file):
        sentinel = UploadSentinel.from_policy(policy_file)
        result = sentinel.validate(pdf_file)
        assert result.passed

    def test_validate_bytes(self, pdf_file):
        sentinel = UploadSentinel(
            allowed_extensions=[".pdf"],
            max_file_size="10MB",
            check_magic_bytes=True,
        )
        data = pdf_file.read_bytes()
        result = sentinel.validate_bytes(data, "document.pdf")
        assert result.passed
        assert result.filename == "document.pdf"

    def test_findings_are_recorded(self, pdf_file):
        sentinel = UploadSentinel(
            allowed_extensions=[".pdf"],
            max_file_size="10MB",
        )
        result = sentinel.validate(pdf_file)
        assert result.findings and result.passed_checks

    def test_file_not_found(self):
        sentinel = UploadSentinel(allowed_extensions=[".pdf"])
        with pytest.raises(FileNotFoundError):
            sentinel.validate("/nonexistent/file.pdf")


class TestValidateBytesUntrustedFilename:
    def test_traversal_filename_does_not_touch_outside_files(self, tmp_path):
        import os
        import tempfile

        victim_dir = Path(tempfile.mkdtemp())
        victim = victim_dir / "victim.txt"
        victim.write_text("ORIGINAL")
        rel = os.path.relpath(victim, tempfile.gettempdir())

        sentinel = UploadSentinel(allowed_extensions=[".txt"], check_magic_bytes=False)
        result = sentinel.validate_bytes(b"x", rel)

        assert victim.read_text() == "ORIGINAL"
        assert not result.passed
        assert any(f.check == "path_traversal" and not f.passed for f in result.findings)

    def test_absolute_path_filename_rejected(self):
        sentinel = UploadSentinel(allowed_extensions=[".txt"], check_magic_bytes=False)
        result = sentinel.validate_bytes(b"x", "/etc/cron.d/evil.txt")
        assert not result.passed

    def test_null_byte_filename_reported_not_raised(self):
        sentinel = UploadSentinel(allowed_extensions=[".jpg"], check_magic_bytes=False)
        result = sentinel.validate_bytes(b"x", "shell.php\x00.jpg")
        assert not result.passed
        assert any(f.check == "null_byte_injection" and not f.passed for f in result.findings)

    def test_very_long_filename_does_not_raise(self):
        sentinel = UploadSentinel(allowed_extensions=[".txt"], check_magic_bytes=False)
        result = sentinel.validate_bytes(b"x", "a" * 1000 + ".txt")
        assert any(f.check == "filename_length" and not f.passed for f in result.findings)

    def test_validate_bytes_never_touches_disk(self, monkeypatch):
        import tempfile

        def boom(*a, **k):
            raise AssertionError("validate_bytes must not create temp files")

        monkeypatch.setattr(tempfile, "mkdtemp", boom)
        monkeypatch.setattr(tempfile, "NamedTemporaryFile", boom)
        result = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"x", "a.txt")
        assert result.passed

    def test_original_filename_preserved_in_result(self):
        result = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"x", "../a.txt")
        assert result.filename == "../a.txt"


class TestContentChecksDefaultOn:
    EVIL_SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'

    def test_library_default_runs_content_checks(self):
        result = UploadSentinel(allowed_extensions=[".svg"]).validate_bytes(
            self.EVIL_SVG, "evil.svg"
        )
        assert any(f.check == "svg_script" and not f.passed for f in result.findings)

    def test_library_opt_out(self):
        result = UploadSentinel(allowed_extensions=[".svg"], check_content=False).validate_bytes(
            self.EVIL_SVG, "evil.svg"
        )
        assert not any(f.check == "svg_script" for f in result.findings)

    def test_policy_without_content_section_defaults_on(self):
        from upload_sentinel.policy import Policy

        assert Policy.from_yaml("version: '1'\nrules: {}\n").check_content is True

    def test_policy_can_disable(self):
        from upload_sentinel.policy import Policy

        policy = Policy.from_yaml("version: '1'\nrules:\n  content:\n    check: false\n")
        assert policy.check_content is False
