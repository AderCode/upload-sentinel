"""The Unicode Path names in an entry's local header must be the ones its central directory has.

Extractors that walk local headers and those that read the central directory would otherwise
write the entry under different names, so the archive is not well-formed.
"""

from __future__ import annotations

import struct
import zlib

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip"])


def unicode_path(name: bytes, shown: bytes) -> bytes:
    body = b"\x01" + struct.pack("<I", zlib.crc32(name)) + shown
    return struct.pack("<HH", 0x7075, len(body)) + body


def build(name: bytes, local_extra: bytes, central_extra: bytes, body: bytes = b"hi\n") -> bytes:
    crc = zlib.crc32(body)
    local = (
        struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 0x21, crc, len(body), len(body),
                    len(name), len(local_extra))
        + name + local_extra + body
    )  # fmt: skip
    central = (
        struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 0x031E, 20, 0, 0, 0, 0x21, crc, len(body),
                    len(body), len(name), len(central_extra), 0, 0, 0, 0o100644 << 16, 0)
        + name + central_extra
    )  # fmt: skip
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + end


def failed(data: bytes) -> set[str]:
    return {f.check for f in S.validate_bytes(data, "a.zip").findings if not f.passed}


@pytest.mark.parametrize(
    ("local_extra", "central_extra"),
    [
        (unicode_path(b"notes.txt", b"shell.php"), b""),
        (unicode_path(b"notes.txt", "photo‮gnp.exe".encode()), b""),
        (unicode_path(b"notes.txt", b"../../escaped.txt"), b""),
        (unicode_path(b"notes.txt", b"other.txt"), unicode_path(b"notes.txt", b"notes2.txt")),
        (b"", unicode_path(b"notes.txt", b"other.txt")),
    ],
)
def test_local_unicode_path_that_differs_fails(local_extra, central_extra):
    assert failed(build(b"notes.txt", local_extra, central_extra)) == {"archive_integrity"}


def test_same_unicode_path_in_both_headers_passes():
    extra = unicode_path(b"notes.txt", b"caf\xc3\xa9.txt")
    assert failed(build(b"notes.txt", extra, extra)) == set()


def test_no_unicode_path_anywhere_passes():
    assert failed(build(b"notes.txt", b"", b"")) == set()
