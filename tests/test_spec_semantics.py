"""Regression tests for behaviours the spec pins down (one per cross-language gotcha)."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel.core import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.validators.content import ContentValidator
from upload_sentinel.validators.file_size import parse_size


def _checks(result, name):
    return [f for f in result.findings if f.check == name]


class TestFilenameSemantics:
    def test_trailing_newline_does_not_pass_char_check(self):
        # "$" would match before a trailing newline; fullmatch must not.
        result = UploadSentinel(allowed_extensions=[".pdf"], check_magic_bytes=False)
        res = result.validate_bytes(b"%PDF-", "a.pdf\n")
        assert any(not f.passed for f in _checks(res, "allowed_characters"))

    def test_length_is_measured_in_utf8_bytes(self):
        s = UploadSentinel(allowed_extensions=[".txt"], max_filename_length=10)
        res = s.validate_bytes(b"x", "日本語日.txt")  # 4 chars + 4 = 8 chars, 16 bytes
        assert any(not f.passed for f in _checks(res, "filename_length"))

    def test_reserved_name_applies_before_first_dot(self):
        res = UploadSentinel(allowed_extensions=[".gz"]).validate_bytes(b"\x1f\x8b", "CON.tar.gz")
        assert any(not f.passed for f in _checks(res, "reserved_name"))

    def test_trailing_dot_is_flagged(self):
        res = UploadSentinel(blocked_extensions=[".exe"]).validate_bytes(b"x", "shell.php.")
        assert any(not f.passed for f in _checks(res, "filename_format"))

    @pytest.mark.parametrize("name", ["x.php ", "x.php.", "x.php. .", "x.PHP "])
    def test_trailing_dot_or_space_does_not_hide_blocked_extension(self, name):
        # Windows ignores trailing dots/spaces, so these run as x.php.
        res = UploadSentinel(blocked_extensions=[".bak"]).validate_bytes(b"x", name)
        assert any(not f.passed for f in _checks(res, "extension_blocklist"))
        assert not res.passed

    @pytest.mark.parametrize("name", ["x.php ", "x.php."])
    def test_trailing_dot_or_space_does_not_pass_allowlist_for_other_type(self, name):
        res = UploadSentinel(allowed_extensions=[".pdf"]).validate_bytes(b"x", name)
        assert any(not f.passed for f in _checks(res, "extension_allowlist"))

    def test_trailing_space_does_not_skip_content_checks(self):
        svg = b"<svg><script>alert(1)</script></svg>"
        for name in ["a.svg ", "a.svg."]:
            findings = ContentValidator().validate(UploadInput(name, svg))
            assert any(f.check == "svg_script" and not f.passed for f in findings), name

    def test_trailing_space_does_not_skip_magic_bytes(self):
        res = UploadSentinel(allowed_extensions=[".png"]).validate_bytes(b"<?php ?>", "a.png ")
        assert any(not f.passed for f in _checks(res, "magic_bytes"))

    def test_backslash_separator_is_traversal(self):
        res = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"x", "dir\\a.txt")
        assert not res.passed


class TestSizeParsing:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [("10MB", 10 * 1024**2), ("1.5kb", 1536), ("1024", 1024), (" 5 B ", 5), ("0.1KB", 102)],
    )
    def test_valid(self, text, expected):
        assert parse_size(text) == expected

    @pytest.mark.parametrize(
        "text", ["١٠MB", "1KB", "1_000", "-5", "1e3", "MB", "", "1 TB", "1.MB"]
    )
    def test_rejects_non_ascii_and_odd_forms(self, text):
        with pytest.raises(ValueError, match="Invalid size"):
            parse_size(text)

    def test_negative_int_rejected(self):
        with pytest.raises(ValueError):
            parse_size(-1)


class TestContentSemantics:
    def test_non_zip_with_zip_extension_fails_closed(self):
        findings = ContentValidator().validate(UploadInput("x.zip", b"not a zip at all"))
        assert any(f.check == "archive_integrity" and not f.passed for f in findings)

    def test_corrupt_docx_fails_closed(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "x")
        findings = ContentValidator().validate(UploadInput("x.docx", buf.getvalue()[:-10]))
        assert any(f.check == "archive_integrity" and not f.passed for f in findings)

    def test_truncated_input_fails_closed(self):
        up = UploadInput("big.zip", b"PK\x03\x04", size=10_000_000)
        findings = ContentValidator().validate(up)
        assert [f.check for f in findings] == ["content_not_inspected"]
        assert not findings[0].passed

    def test_oversized_file_on_disk_is_not_fully_loaded(self, tmp_path):
        p = tmp_path / "big.bin"
        p.write_bytes(b"A" * 5000)
        res = UploadSentinel(max_file_size=1000, check_magic_bytes=False).validate(p)
        assert not res.passed
        assert _checks(res, "content_not_inspected") or _checks(res, "file_size")

    @pytest.mark.parametrize("bom", [b"\xff\xfe", b"\xfe\xff"])
    def test_utf16_svg_is_refused(self, bom):
        svg = bom + "<svg><script>alert(1)</script></svg>".encode("utf-16-le")
        findings = ContentValidator().validate(UploadInput("x.svg", svg))
        assert any(f.check == "svg_encoding" and not f.passed for f in findings)

    def test_svg_detection_is_case_insensitive_ascii(self):
        findings = ContentValidator().validate(
            UploadInput("x.svg", b"<svg><SCRIPT>alert(1)</SCRIPT></svg>")
        )
        assert any(f.check == "svg_script" and not f.passed for f in findings)

    def test_svg_href_with_odd_whitespace(self):
        svg = b'<svg><use href\t=\n"http://evil.example/x.svg#a"/></svg>'
        findings = ContentValidator().validate(UploadInput("x.svg", svg))
        assert any(f.check == "svg_script" and not f.passed for f in findings)
