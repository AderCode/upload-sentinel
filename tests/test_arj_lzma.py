"""Raw LZMA and ARJ archives are recognised by their structure under any name."""

from __future__ import annotations

import io
import lzma
import random
import struct
import tarfile
import zlib

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".txt", ".csv", ".bin", ".zip"])


def tar_lzma() -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        data = b"<?php system($_GET[1]);"
        info = tarfile.TarInfo("../../evil.php")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return lzma.compress(b.getvalue(), format=lzma.FORMAT_ALONE)


def arj(name: bytes = b"evil.php") -> bytes:
    # Main header: first_hdr_size, versions, host OS, flags, security version, file type 2,
    # reserved, timestamps and sizes; then the archive name, an empty comment.
    fixed = bytes([30, 11, 1, 0, 0, 0, 2, 0]) + bytes(22)
    basic = fixed + name + b"\0" + b"\0"
    return (
        b"\x60\xea"
        + struct.pack("<H", len(basic))
        + basic
        + struct.pack("<I", zlib.crc32(basic))
        + b"\0\0"
    )


def _not_inspected(data: bytes, name: str = "notes.txt") -> bool:
    result = S.validate_bytes(data, name)
    return [f.check for f in result.findings if not f.passed] == ["content_not_inspected"]


@pytest.mark.parametrize("name", ["notes.txt", "data.csv"])
def test_renamed_tar_lzma_fails(name):
    assert _not_inspected(tar_lzma(), name)


@pytest.mark.parametrize("preset", [0, 6, 9])
def test_real_lzma_streams_are_recognised(preset):
    data = lzma.compress(b"hello " * 100, format=lzma.FORMAT_ALONE, preset=preset)
    assert _not_inspected(data)


def test_renamed_arj_fails():
    assert _not_inspected(arj())


def test_arj_with_a_wrong_header_crc_is_not_an_arj():
    data = bytearray(arj())
    data[-3] ^= 0xFF  # inside the CRC
    assert S.validate_bytes(bytes(data), "notes.txt").passed


def test_lzma_inside_a_zip_is_not_opened():
    b = io.BytesIO()
    import zipfile

    with zipfile.ZipFile(b, "w") as z:
        z.writestr("logs.bin", tar_lzma())
    result = S.validate_bytes(b.getvalue(), "a.zip")
    assert "archive_nesting" in {f.check for f in result.findings if not f.passed}


def test_text_and_random_bytes_are_not_taken_for_lzma_or_arj():
    assert S.validate_bytes(b"]\x00\x00\x80\x00 not really", "notes.txt").passed
    assert S.validate_bytes("`ê looks like ARJ".encode("latin-1"), "notes.txt").passed
    rng = random.Random(5)  # noqa: S311
    for _ in range(300):
        assert S.validate_bytes(rng.randbytes(4000), "blob.bin").passed
