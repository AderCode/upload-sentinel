"""Hostile inputs for fail-closed branches the rest of the suite never reached.

Each of these guards turns a malformed or abusive input into a failure. Without a test, a
change that let one of them accept the input instead would go unnoticed.
"""

from __future__ import annotations

import io
import struct
import zipfile
import zlib

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators.image_header import image_size

ZIPS = UploadSentinel(allowed_extensions=[".zip"])


def z(*entries: tuple[str, bytes], deflate: bool = True) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


def _failed(result) -> set[str]:
    return {f.check for f in result.findings if not f.passed}


# ---- ZIP structure -------------------------------------------------------------------


def test_zip64_record_with_extensible_data_fails():
    data = z(("a.txt", b"hello"))
    eocd = data.rfind(b"PK\x05\x06")
    _, _, n, _, size_cd, off_cd, _ = struct.unpack("<4H2LH", data[eocd + 4 : eocd + 22])
    body = data[:eocd]
    rec = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 52, 45, 45, 0, 0, n, n, size_cd, off_cd)
    loc = b"PK\x06\x07" + struct.pack("<IQI", 0, len(body), 1)
    end = b"PK\x05\x06" + struct.pack("<4H2LH", *[0xFFFF] * 4, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    assert "archive_integrity" in _failed(ZIPS.validate_bytes(body + rec + loc + end, "a.zip"))


@pytest.mark.parametrize("extra", [b"", struct.pack("<HH", 1, 4) + b"\0" * 4])
def test_local_zip64_sizes_without_their_values_fail(extra):
    # The local header says "see the ZIP64 extra field" but it is missing or too short.
    data = bytearray(z(("a.txt", b"hello"), deflate=False))
    struct.pack_into("<LL", data, 18, 0xFFFFFFFF, 0xFFFFFFFF)
    if extra:
        name_len = struct.unpack_from("<H", data, 26)[0]
        struct.pack_into("<H", data, 28, len(extra))
        data[30 + name_len : 30 + name_len] = extra
        cd = data.rfind(b"PK\x01\x02")
        struct.pack_into("<L", data, cd + 42, 0)  # local header offset stays 0
        eocd = data.rfind(b"PK\x05\x06")
        struct.pack_into("<L", data, eocd + 16, cd)
    assert "archive_integrity" in _failed(ZIPS.validate_bytes(bytes(data), "a.zip"))


def test_corrupt_deflate_stream_with_matching_sizes_fails():
    data = bytearray(z(("a.txt", b"hello world " * 50)))
    name_len = struct.unpack_from("<H", data, 26)[0]
    data[30 + name_len + 2] ^= 0xFF  # inside the compressed data
    assert "archive_integrity" in _failed(ZIPS.validate_bytes(bytes(data), "a.zip"))


def test_malformed_local_extra_field_fails_even_when_the_central_one_is_fine():
    i = zipfile.ZipInfo("a.txt")
    i.extra = struct.pack("<HHI", 0x5455, 4, 0)  # a well-formed timestamp block
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as f:
        f.writestr(i, b"hello")
    data = bytearray(b.getvalue())
    name_len = struct.unpack_from("<H", data, 26)[0]
    struct.pack_into("<H", data, 30 + name_len + 2, 40)  # local copy claims 40 bytes
    assert not ZIPS.validate_bytes(bytes(data), "a.zip").passed


def test_too_short_asi_unix_extra_field_counts_as_a_link():
    i = zipfile.ZipInfo("a.txt")
    i.extra = struct.pack("<HH", 0x756E, 4) + b"\0" * 4
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as f:
        f.writestr(i, b"hello")
    assert "archive_symlink" in _failed(ZIPS.validate_bytes(b.getvalue(), "a.zip"))


# ---- active content (opt-in) ---------------------------------------------------------

ACTIVE = UploadSentinel(allowed_extensions=[".pdf", ".zip", ".txt"], block_active_content=True)


def test_corrupt_object_stream_fails_closed():
    raw = zlib.compress(b"3 0 <</S/JS>>")[:-4] + b"\xff\xff\xff\xff"
    pdf = (
        b"%PDF-1.7\n1 0 obj\n<</Type/ObjStm/N 1/First 4/Filter/FlateDecode>>\nstream\n"
        + raw
        + b"\nendstream\nendobj\n%%EOF\n"
    )
    f = [f for f in ACTIVE.validate_bytes(pdf, "a.pdf").findings if f.check == "active_content"]
    assert f and not f[0].passed and "corrupt" in f[0].message


def test_plain_file_gets_no_active_content_finding():
    result = ACTIVE.validate_bytes(b"hello", "a.txt")
    assert result.passed and not [f for f in result.findings if f.check == "active_content"]


def test_directories_and_corrupt_inner_zips_are_handled():
    inner = bytearray(z(("r.pdf", b"%PDF-1.4\n%%EOF\n")))
    inner[-30] ^= 0xFF  # break the inner archive's directory
    data = z(("folder/", b""), ("inner.zip", bytes(inner)), deflate=False)
    # The archive check fails the broken inner ZIP; the active check must not crash on it.
    assert "archive_integrity" in _failed(ACTIVE.validate_bytes(data, "a.zip"))


def test_active_check_stops_reading_at_the_size_budget():
    s = UploadSentinel(
        allowed_extensions=[".zip"], block_active_content=True, max_unpacked_size="1KB"
    )
    pdf = b"%PDF-1.7\n" + b" " * 4000 + b"<</S/JavaScript>>\n%%EOF\n"
    result = s.validate_bytes(z(("r.pdf", pdf)), "a.zip")
    assert "archive_size" in _failed(result)  # the archive check fails it


# ---- CSV formulas (opt-in) -----------------------------------------------------------


def test_csv_in_a_legacy_encoding_is_still_checked():
    s = UploadSentinel(allowed_extensions=[".csv"], block_csv_formulas=True)
    data = "café,=cmd|' /C calc'!A0\n".encode("cp1252")  # not valid UTF-8
    assert "csv_formula" in _failed(s.validate_bytes(data, "a.csv"))


def test_csv_reports_at_most_five_cells():
    s = UploadSentinel(allowed_extensions=[".csv"], block_csv_formulas=True)
    f = next(
        f for f in s.validate_bytes(b"=1+1\n" * 20, "a.csv").findings if f.check == "csv_formula"
    )
    assert f.message.count("line") == 5


# ---- image header loop caps ----------------------------------------------------------


def test_gif_with_too_many_blocks_is_unreadable():
    head = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0, 0, 0)
    blocks = b"\x21\xfe\x00" * 100_001  # empty comment extensions
    assert image_size(".gif", head + blocks + b";") is None


def test_jpeg_with_too_many_segments_is_unreadable():
    segments = b"\xff\xe1\x00\x02" * 10_001
    assert image_size(".jpg", b"\xff\xd8" + segments) is None


def test_tiff_with_no_pages_is_unreadable():
    assert image_size(".tif", b"II*\x00" + struct.pack("<I", 0)) is None


# ---- parser guards behind Python's own zip reader ------------------------------------
# Python's zipfile rejects some of these shapes first. The guards still matter: a port has
# no zipfile in front of it, and the spec requires them.

from upload_sentinel.validators import content as zip_guards  # noqa: E402


def _one(data: bytes):
    zf = zipfile.ZipFile(io.BytesIO(data))
    return zf, zf.infolist()


def test_invalid_deflate_block_type_fails():
    data = bytearray(z(("a.txt", b"hello world " * 50)))
    name_len = struct.unpack_from("<H", data, 26)[0]
    data[30 + name_len] = 0x07  # final block, type 3 (reserved): zlib must reject it
    assert "archive_integrity" in _failed(ZIPS.validate_bytes(bytes(data), "a.zip"))


def test_guard_no_end_record():
    zf, entries = _one(z(("a.txt", b"x")))
    assert not zip_guards._is_canonical_zip(b"no end record here", zf, entries)


def test_guard_zip64_locator_and_record():
    data = z(("a.txt", b"x"))
    eocd = data.rfind(b"PK\x05\x06")
    assert zip_guards._zip64_end_record(data, eocd) is None  # no locator before the end record
    rec = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 52, 45, 45, 0, 0, 1, 1, 0, 0)
    loc = b"PK\x06\x07" + struct.pack("<IQI", 0, 0, 1)
    blob = rec + loc + b"PK\x05\x06" + bytes(18)
    assert zip_guards._zip64_end_record(blob, len(rec) + len(loc)) is None  # extensible data


def test_guard_first_entry_not_at_offset_zero():
    zf, entries = _one(z(("a.txt", b"x")))
    entries[0].header_offset = 5
    assert not zip_guards._entries_are_contiguous(z(("a.txt", b"x")), zf, entries)


@pytest.mark.parametrize("width", [13, 16])
def test_guard_data_descriptor_layout(width):
    zf, entries = _one(z(("a.txt", b"x")))
    # 13 is no descriptor layout; 16 needs PK\x07\x08 first, and needs the bytes to exist
    assert not zip_guards._descriptor_follows(b"\0" * 8, 0, entries[0], width)


def test_guard_extra_field_with_a_cut_block_header():
    assert zip_guards._extra_blocks(b"\x55\x54\x05") is None
    assert zip_guards._extra_says_link(b"\x55\x54\x05")


def test_guard_zip64_locator_naming_two_disks():
    rec = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, 1, 1, 0, 0)
    loc = b"PK\x06\x07" + struct.pack("<IQI", 0, 0, 2)
    blob = rec + loc + b"PK\x05\x06" + bytes(18)
    assert zip_guards._zip64_end_record(blob, len(rec) + len(loc)) is None


def test_local_zip64_value_found_after_another_extra_block():
    # Sizes 0xFFFFFFFF in the local header, the real values in a ZIP64 block that comes after
    # a timestamp block: the reader must walk past the first block and compare the values.
    data = bytearray(z(("a.txt", b"hello"), deflate=False))
    name_len = struct.unpack_from("<H", data, 26)[0]
    usize, csize = 5, 5
    extra = struct.pack("<HHI", 0x5455, 4, 0) + struct.pack("<HHQQ", 1, 16, usize + 1, csize)
    struct.pack_into("<LL", data, 18, 0xFFFFFFFF, 0xFFFFFFFF)
    struct.pack_into("<H", data, 28, len(extra))
    data[30 + name_len : 30 + name_len] = extra
    cd = data.rfind(b"PK\x01\x02")
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<L", data, eocd + 16, cd)
    # The ZIP64 block says 6 bytes where the directory says 5: not the archive it claims.
    assert "archive_integrity" in _failed(ZIPS.validate_bytes(bytes(data), "a.zip"))
