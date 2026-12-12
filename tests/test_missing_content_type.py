"""With a Content-Type allowlist, a request that sends no Content-Type fails: a missing type
cannot be one of the allowed ones. Without an allowlist nothing changes."""

from __future__ import annotations

from upload_sentinel import UploadSentinel

PDF = b"%PDF-1.4\n%%EOF\n"


def test_no_content_type_fails_an_allowlist():
    s = UploadSentinel(allowed_extensions=[".pdf"], allowed_content_types=["application/pdf"])
    result = s.validate_bytes(PDF, "a.pdf", None)
    finding = next(f for f in result.findings if f.check == "content_type_allowlist")
    assert not result.passed and not finding.passed and finding.severity.value == "high"


def test_no_allowlist_still_only_notes_the_missing_header():
    result = UploadSentinel(allowed_extensions=[".pdf"]).validate_bytes(PDF, "a.pdf", None)
    assert result.passed
