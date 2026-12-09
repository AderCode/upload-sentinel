"""Tests for Content-Type validation."""

from __future__ import annotations

from upload_sentinel.core import UploadSentinel


def test_allowlist_miss_fails_overall(tmp_file):
    s = UploadSentinel(allowed_content_types=["application/pdf"], check_magic_bytes=False)
    result = s.validate(tmp_file("a.pdf", b"%PDF-1.4"), content_type="text/html")
    assert not result.passed
