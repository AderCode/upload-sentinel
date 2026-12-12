"""ZIP entries that readers cannot open (encrypted, patched) are refused before anything reads
them, with every option on and whatever the archive's sizes."""

from __future__ import annotations

import io
import struct
import zipfile

import pytest

from upload_sentinel import UploadSentinel

EXTS = [".zip", ".docx"]
SENTINELS = [
    UploadSentinel(allowed_extensions=EXTS),
    UploadSentinel(allowed_extensions=EXTS, block_active_content=True),
]


def with_flag(data: bytes, flag: int, entry: int = 0) -> bytes:
    """Set a general-purpose flag bit on one entry, in its local header and directory record."""
    out = bytearray(data)
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        pos = -1
        for _ in range(entry + 1):
            pos = out.index(sig, pos + 1)
        (flags,) = struct.unpack_from("<H", out, pos + at)
        struct.pack_into("<H", out, pos + at, flags | flag)
    return bytes(out)


def docx(big: bool = False) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", b"0" * (200_000_000 if big else 10))
    return b.getvalue()


@pytest.mark.parametrize(
    "flag", [0x1, 0x20, 0x40, 0x2000], ids=["encrypted", "patched", "strong", "cd"]
)
@pytest.mark.parametrize("big", [False, True], ids=["small", "over-the-limits"])
@pytest.mark.parametrize("sentinel", SENTINELS, ids=["default", "active-content"])
def test_unreadable_entries_fail_integrity_without_raising(sentinel, flag, big):
    result = sentinel.validate_bytes(with_flag(docx(big), flag), "a.docx")
    assert "archive_integrity" in {f.check for f in result.failed_checks}


def test_an_unreadable_entry_inside_a_zip_fails_closed_with_active_content():
    inner = with_flag(docx(), 0x20)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("inner.docx", inner)
    result = SENTINELS[1].validate_bytes(b.getvalue(), "a.zip")
    assert not result.passed


@pytest.mark.parametrize("flag", [0x20, 0x40])
def test_a_flag_set_only_in_the_local_header_fails(flag):
    data = bytearray(docx())
    pos = data.index(b"PK\x03\x04")
    (flags,) = struct.unpack_from("<H", data, pos + 6)
    struct.pack_into("<H", data, pos + 6, flags | flag)
    result = SENTINELS[1].validate_bytes(bytes(data), "a.docx")
    assert "archive_integrity" in {f.check for f in result.failed_checks}
