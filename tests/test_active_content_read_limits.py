"""With block_active_content, nothing in a ZIP is read beyond the archive limits.

A level whose declared sizes break the limits is not read at all (the archive findings fail
it), whatever its compression method, and the levels read share one budget with the archive
check, so nesting cannot multiply the work.
"""

from __future__ import annotations

import io
import os
import tracemalloc
import zipfile

import pytest

from tests.timing import assert_quick
from upload_sentinel import UploadSentinel
from upload_sentinel.validators import active_content, content

ON = UploadSentinel(allowed_extensions=[".zip", ".docx"], block_active_content=True)


def _failed(result):
    return {f.check for f in result.failed_checks}


def z(entries, mode=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", mode) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


@pytest.fixture
def reads(monkeypatch):
    """Bytes decompressed by entry peeks and whole-entry reads (the archive check peeks too)."""
    count = [0]
    peek = content._peek_entry
    read = getattr(active_content, "read_entry", None)

    def counting_peek(zf, e, *args):
        count[0] += e.file_size
        return peek(zf, e, *args)

    def counting_read(zf, e):
        count[0] += e.file_size
        return read(zf, e)

    monkeypatch.setattr(content, "_peek_entry", counting_peek)
    monkeypatch.setattr(content, "read_entry", counting_read, raising=False)
    monkeypatch.setattr(active_content, "read_entry", counting_read, raising=False)
    return count


def test_bzip2_bomb_is_not_decompressed(reads):
    data = z([("a.bin", b"\0" * (64 << 20))], zipfile.ZIP_BZIP2)
    result = ON.validate_bytes(data, "a.zip")
    assert reads[0] == 0
    assert_quick(ON.validate_bytes, data, "a.zip", limit=0.1)  # under 1 ms; 0.16 s when read
    assert "archive_bomb" in _failed(result)


def test_office_part_over_the_ratio_is_not_read():
    data = z([("[Content_Types].xml", b"\0" * (32 << 20)), ("word/document.xml", b"<w/>")])
    tracemalloc.start()
    try:
        result = ON.validate_bytes(data, "a.docx")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "archive_bomb" in _failed(result)
    assert peak < 8 << 20, peak  # was about 70 MiB: the part was read whole, then lowercased


def test_nested_levels_share_one_budget_with_the_archive_check(reads):
    # Each nested ZIP is within the ratio on its own (about 50:1), but together they declare
    # 300 MB, three times max_unpacked_size. Each check now decompresses only about the first
    # 100 MB (it was about 400 MB in all, and grew with the number of nested ZIPs).
    part = os.urandom(2000) + b"\0" * 98_000
    inner = z([("x.bin", part)])
    data = z([(f"{i}.zip", inner) for i in range(3000)], zipfile.ZIP_STORED)
    result = ON.validate_bytes(data, "a.zip")
    assert "archive_size" in _failed(result)
    assert reads[0] <= 2.5 * content.MAX_DECOMPRESS_SIZE, reads[0]


def test_an_entry_holding_more_than_declared_is_never_read_past_its_size():
    data = z([("a.txt", b"x" * 100)], zipfile.ZIP_STORED)
    zf = zipfile.ZipFile(io.BytesIO(data))
    e = zf.infolist()[0]
    e.file_size = 10  # the directory now understates the data
    with pytest.raises(Exception):  # noqa: B017 - zipfile's own error or ours: never data
        active_content.read_entry(zf, e)


def test_a_clean_office_file_still_passes():
    data = z(
        [
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<document/>"),
        ]
    )
    result = ON.validate_bytes(data, "a.docx")
    finding = next(f for f in result.findings if f.check == "active_content")
    assert finding.passed
