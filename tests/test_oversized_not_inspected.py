"""An upload over the size limit fails anyway, so its content is neither inspected nor sent to
a scanner: it costs no more than a file at the limit. And the size is never taken as less
than the bytes given."""

from __future__ import annotations

from tests.timing import assert_quick
from upload_sentinel import UploadInput, UploadSentinel


class _Counting:
    calls = 0

    def scan(self, data: bytes) -> list[str]:
        _Counting.calls += 1
        return []


def _checks(result) -> dict[str, bool]:
    return {f.check: f.passed for f in result.findings}


def test_an_oversized_svg_is_not_scanned_for_content():
    s = UploadSentinel(allowed_extensions=[".svg"], max_file_size=1000)
    data = b"<svg onload='x'>" + b" " * 2000
    checks = _checks(s.validate_bytes(data, "a.svg"))
    assert checks["file_size"] is False
    assert checks["content_not_inspected"] is False
    assert "svg_script" not in checks


def test_an_oversized_upload_is_not_sent_to_the_scanner():
    _Counting.calls = 0
    s = UploadSentinel(allowed_extensions=[".txt"], max_file_size=1000, scanner=_Counting())
    checks = _checks(s.validate_bytes(b"x" * 2000, "a.txt"))
    assert _Counting.calls == 0
    assert checks["malware_not_scanned"] is False


def test_a_huge_oversized_upload_costs_no_more_than_one_at_the_limit():
    s = UploadSentinel(allowed_extensions=[".svg"])  # 10 MB limit
    data = b"<svg>" + b"<!doctype " * 6_000_000  # 60 MB
    assert_quick(s.validate_bytes, data, "a.svg", limit=0.5)  # a few ms; 2 s when inspected


def test_a_size_smaller_than_the_data_is_not_believed():
    s = UploadSentinel(allowed_extensions=[".txt"], max_file_size=1000)
    result = s.validate_upload(UploadInput("a.txt", b"x" * 2000, None, size=10))
    assert _checks(result)["file_size"] is False
