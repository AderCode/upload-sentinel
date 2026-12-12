"""Content checks never raise out of validate: a header that looks like an archive but has no
terminator, or any check that breaks on its input, gives a failing finding instead."""

from __future__ import annotations

import struct

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators import content

S = UploadSentinel(blocked_extensions=[".exe"])


@pytest.mark.parametrize("order", "<>")
def test_a_cpio_like_header_whose_name_has_no_nul_is_judged(order):
    data = (
        struct.pack(order + "H", 0o070707)
        + b"\0" * 4
        + struct.pack(order + "H", 0o100644)
        + b"\0" * 12
        + struct.pack(order + "H", 8)
        + b"\0" * 4
        + b"A" * 8
        + b"x" * 100
    )
    result = S.validate_bytes(data, "a.dat")
    assert isinstance(result.passed, bool)


def test_a_check_that_breaks_fails_the_file(monkeypatch):
    def broken(data: bytes) -> str | None:
        raise IndexError("boom")

    monkeypatch.setattr(content, "uninspected_archive_format", broken)
    result = S.validate_bytes(b"hello", "a.txt")
    failed = [f for f in result.findings if not f.passed]
    assert not result.passed
    assert [(f.check, f.severity.value) for f in failed] == [("content_not_inspected", "high")]
    assert "IndexError" in failed[0].message
