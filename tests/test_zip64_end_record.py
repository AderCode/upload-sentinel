"""A ZIP64 end record is held to the same rules as a plain one: it must match what was parsed."""

from __future__ import annotations

import io
import struct
import zipfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip"])


def plain() -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.txt", b"hello")
        z.writestr("b.txt", b"world")
    return b.getvalue()


def to_zip64(
    data: bytes, *, delta=0, count=None, disk=0, loc_disks=1, rec_size=44, gap=b""
) -> bytes:
    """Rewrite the end record as ZIP64: a ZIP64 record, its locator, then an end record whose
    fields all hold the ZIP64 markers."""
    eocd = data.rfind(b"PK\x05\x06")
    _, _, n, _, size_cd, off_cd, _ = struct.unpack("<4H2LH", data[eocd + 4 : eocd + 22])
    body = data[:eocd] + gap
    c = n if count is None else count
    rec = b"PK\x06\x06" + struct.pack(
        "<QHHIIQQQQ", rec_size, 45, 45, disk, disk, c, c, size_cd, off_cd + delta
    )
    loc = b"PK\x06\x07" + struct.pack("<IQI", 0, len(body), loc_disks)
    end = b"PK\x05\x06" + struct.pack("<4H2LH", *[0xFFFF] * 4, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return body + rec + loc + end


def _integrity(data: bytes) -> bool:
    return any(
        f.check == "archive_integrity" and not f.passed
        for f in S.validate_bytes(data, "a.zip").findings
    )


def test_a_consistent_zip64_end_record_passes():
    assert S.validate_bytes(to_zip64(plain()), "a.zip").passed


@pytest.mark.parametrize(
    "kw",
    [
        {"count": 1},  # a reader trusting the count sees one entry of two
        {"count": 5},
        {"disk": 1},
        {"loc_disks": 2},
        {"delta": -10},  # the declared directory offset is not where it is
    ],
)
def test_zip64_end_record_that_disagrees_fails(kw):
    assert _integrity(to_zip64(plain(), **kw))


def test_end_record_fields_must_be_markers_or_match():
    data = bytearray(to_zip64(plain()))
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<H", data, eocd + 10, 7)  # total entries: neither the marker nor 2
    assert _integrity(bytes(data))


def test_a_lone_marker_without_a_zip64_record_fails():
    data = bytearray(plain())
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<L", data, eocd + 16, 0xFFFFFFFF)  # offset marker, no ZIP64 record
    assert _integrity(bytes(data))
