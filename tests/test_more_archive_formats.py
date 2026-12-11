"""More archive formats nothing here opens are recognised by their bytes and by their names."""

from __future__ import annotations

import io
import lzma
import random
import struct
import zipfile

import pytest

from upload_sentinel import UploadSentinel

NEW_EXTS = [".ar", ".a", ".deb", ".cpio", ".lz4", ".lzh", ".lha", ".tbz", ".tlz"]
S = UploadSentinel(allowed_extensions=[".txt", ".bin", ".zip", *NEW_EXTS])


def v7_tar(name: bytes = b"../../shell.php", data: bytes = b"<?php x();") -> bytes:
    """A classic Unix V7 tar header: no "ustar" magic, just fields and a checksum."""
    h = bytearray(512)
    h[0 : len(name)] = name
    h[100:108] = b"0000644\0"
    h[108:116] = b"0001750\0"
    h[116:124] = b"0001750\0"
    h[124:136] = b"%011o\0" % len(data)
    h[136:148] = b"14701563521\0"
    h[148:156] = b" " * 8
    h[156] = ord("0")
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h) + data.ljust(512, b"\0") + bytes(1024)


def ar(names: list[bytes]) -> bytes:
    out = b"!<arch>\n"
    for n in names:
        body = b"x" * 4
        out += n.ljust(16) + b"0".ljust(12) + b"0".ljust(6) * 2 + b"100644".ljust(8)
        out += str(len(body)).encode().ljust(10) + b"`\n" + body
    return out


def cpio_ascii(magic: bytes) -> bytes:
    fields = b"".join(b"%08X" % v for v in (1, 0o100644, 0, 0, 1, 0, 4, 0, 0, 0, 0, 12, 0))
    return magic + fields + b"../../x.php\0" + b"\0" * 2 + b"x" * 4


def cpio_odc() -> bytes:
    fields = b"".join(b"%06o" % v for v in (0, 1, 0o100644, 0, 0, 1, 0)) + b"%011o" % 0
    return b"070707" + fields + b"%06o" % 12 + b"%011o" % 4 + b"../../x.php\0" + b"x" * 4


def cpio_binary(endian: str) -> bytes:
    head = struct.pack(endian + "13H", 0o070707, 0, 1, 0o100644, 0, 0, 1, 0, 0, 0, 12, 0, 4)
    return head + b"../../x.php\0" + b"x" * 4


def lzh(method: bytes = b"-lh5-") -> bytes:
    rest = method + struct.pack("<IIIBB", 4, 4, 0, 0x20, 0) + bytes([11]) + b"../../x.php"
    rest += b"\0\0" + b"x" * 4
    return bytes([len(rest) - 6, sum(rest) & 0xFF]) + rest


def lzma_dict(dict_size: int) -> bytes:
    data = bytearray(lzma.compress(b"hello " * 400, format=lzma.FORMAT_ALONE))
    data[1:5] = struct.pack("<I", dict_size)
    return bytes(data)


BY_BYTES = {
    "v7 tar": v7_tar(),
    "ar": ar([b"evil.php/"]),
    "deb": ar([b"debian-binary", b"control.tar.gz"]),
    "cpio newc": cpio_ascii(b"070701"),
    "cpio crc": cpio_ascii(b"070702"),
    "cpio odc": cpio_odc(),
    "cpio binary little-endian": cpio_binary("<"),
    "cpio binary big-endian": cpio_binary(">"),
    "lz4 frame": b"\x04\x22\x4d\x18\x64\x40\xa7" + b"\x05\x00\x00\x80hello" + bytes(4),
    "lz4 legacy": b"\x02\x21\x4c\x18" + b"\x05\x00\x00\x00hello",
    "lzh -lh5-": lzh(),
    "lzh -lh0-": lzh(b"-lh0-"),
    "lzma, odd dictionary size": lzma_dict(0x800001),
    "lzma, dictionary size not a power of two": lzma_dict(70_000),
}


def failed(data: bytes, name: str) -> set[str]:
    return {f.check for f in S.validate_bytes(data, name).findings if not f.passed}


@pytest.mark.parametrize("kind", BY_BYTES)
def test_recognised_under_any_name(kind):
    assert failed(BY_BYTES[kind], "notes.bin") == {"content_not_inspected"}


@pytest.mark.parametrize("kind", BY_BYTES)
def test_recognised_inside_a_zip(kind):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("data.bin", BY_BYTES[kind])
    assert "archive_nesting" in failed(b.getvalue(), "a.zip")


@pytest.mark.parametrize("ext", NEW_EXTS)
def test_recognised_by_name(ext):
    assert "content_not_inspected" in failed(b"hello", "backup" + ext)


def test_a_tar_header_with_a_wrong_checksum_is_not_a_tar():
    data = bytearray(v7_tar())
    data[150] = ord("7") if data[150] != ord("7") else ord("6")
    assert failed(bytes(data), "notes.bin") == set()


def test_lzma_shaped_headers_that_do_not_decode_are_not_lzma():
    # The first 14 bytes pass every header rule; what follows is not LZMA data.
    rng = random.Random(7)  # noqa: S311
    for dict_size in (5000, 70_000, 0x123456):
        head = bytes([0x5D]) + struct.pack("<IQ", dict_size, 2**64 - 1) + b"\0"
        assert failed(head + rng.randbytes(2000), "icon.bin") == set()


def test_text_and_random_bytes_are_not_taken_for_these_formats():
    assert failed(b"!<arch is not an archive\n" * 4, "notes.txt") == set()
    assert failed(b"070701 is a number\n" * 10, "notes.txt") == set()
    rng = random.Random(11)  # noqa: S311
    for _ in range(300):
        assert failed(rng.randbytes(4000), "blob.bin") == set()
