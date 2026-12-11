"""Every way a ZIP entry can tell an extractor "this is a link" fails archive_symlink."""

from __future__ import annotations

import io
import struct
import zipfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip"])
S_IFLNK = 0o120000
S_IFREG = 0o100000


def _zip(info: zipfile.ZipInfo, data: bytes = b"../../etc/passwd") -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr(info, data)
    return b.getvalue()


def _info(extra: bytes = b"", attr: int = S_IFREG << 16) -> zipfile.ZipInfo:
    i = zipfile.ZipInfo("link")
    i.create_system = 3
    i.external_attr = attr | 0o644 << 16
    i.extra = extra
    return i


def asi(mode: int, link: bytes = b"") -> bytes:
    body = struct.pack("<IHIHH", 0, mode, len(link), 0, 0) + link
    return struct.pack("<HH", 0x756E, len(body)) + body


def pkware_unix(link: bytes = b"") -> bytes:
    body = struct.pack("<IIHH", 0, 0, 0, 0) + link
    return struct.pack("<HH", 0x000D, len(body)) + body


def _symlink(data: bytes) -> bool:
    return any(
        f.check == "archive_symlink" and not f.passed
        for f in S.validate_bytes(data, "a.zip").findings
    )


def test_mode_bits_still_count():
    assert _symlink(_zip(_info(attr=S_IFLNK << 16)))


@pytest.mark.parametrize(
    "extra",
    [
        asi(S_IFLNK | 0o777),
        asi(S_IFREG | 0o644, b"../../etc/passwd"),  # a link target, whatever the mode
        pkware_unix(b"../../etc/passwd"),
    ],
)
def test_link_in_an_extra_field_fails(extra):
    assert _symlink(_zip(_info(extra)))


def test_link_marked_only_in_the_local_header_fails():
    data = bytearray(_zip(_info(asi(S_IFLNK | 0o777))))
    cd = data.rfind(b"PK\x01\x02")
    # The central copy of the extra field gets an unknown id; the local copy keeps 0x756e.
    extra_at = cd + 46 + len(b"link")
    assert data[extra_at : extra_at + 2] == b"\x6e\x75"
    data[extra_at : extra_at + 2] = b"\xfe\xca"
    assert _symlink(bytes(data))


def test_windows_reparse_point_attribute_fails():
    i = _info(attr=0)
    i.create_system = 0
    i.external_attr = 0x400 | 0x20  # FILE_ATTRIBUTE_REPARSE_POINT | ARCHIVE
    assert _symlink(_zip(i))


@pytest.mark.parametrize(
    "extra",
    [b"", asi(S_IFREG | 0o644), pkware_unix(), struct.pack("<HHI", 0x5455, 5, 0)[:9]],
)
def test_ordinary_entries_pass(extra):
    assert not _symlink(_zip(_info(extra), b"hello"))


def test_malformed_extra_field_fails_closed():
    i = _info(struct.pack("<HH", 0x756E, 40) + b"x" * 3)  # says 40 bytes, has 3
    result = S.validate_bytes(_zip(i, b"hello"), "a.zip")
    assert not result.passed
