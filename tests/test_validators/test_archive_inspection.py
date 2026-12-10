"""Archives must be inspected for what they really hold, or fail.

Hostile inputs: a ZIP entry whose compressed data inflates to more than its declared size (a bomb
that the declared sizes hide), an entry whose data does not match its CRC, entries the inflater
cannot read (another compression method, encryption), and archive formats nothing here parses
(.7z, .tar, .gz...), which used to pass content checks without a word.
"""

from __future__ import annotations

import io
import struct
import zipfile
import zlib

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.validators.content import ContentValidator


def make_zip(entries, method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def patch_entry(data: bytes, *, usize=None, crc=None, flags_or=0, method=None) -> bytes:
    """Rewrite the first entry's fields in both its local header and its directory record."""
    out = bytearray(data)
    local = out.index(b"PK\x03\x04")
    central = out.index(b"PK\x01\x02")
    for off, flags_at, method_at, crc_at, usize_at in (
        (local, 6, 8, 14, 22),
        (central, 8, 10, 16, 24),
    ):
        if flags_or:
            (flags,) = struct.unpack_from("<H", out, off + flags_at)
            struct.pack_into("<H", out, off + flags_at, flags | flags_or)
        if method is not None:
            struct.pack_into("<H", out, off + method_at, method)
        if crc is not None:
            struct.pack_into("<I", out, off + crc_at, crc)
        if usize is not None:
            struct.pack_into("<I", out, off + usize_at, usize)
    return bytes(out)


def checks(data: bytes, name: str = "a.zip") -> dict[str, bool]:
    found = {}
    for f in ContentValidator().validate(UploadInput(name, data)):
        found[f.check] = found.get(f.check, True) and f.passed
    return found


PAYLOAD = b"A" * 50_000  # compresses about 100:1, inflates to 50 KB


class TestZipEntriesAreInflated:
    def test_an_honest_archive_passes(self):
        result = checks(make_zip([("a.txt", PAYLOAD[:2000]), ("b.txt", b"hello")]))
        assert all(result.values()), result

    def test_a_stored_archive_passes(self):
        result = checks(make_zip([("a.txt", b"hello")], zipfile.ZIP_STORED))
        assert all(result.values()), result

    def test_an_entry_larger_than_declared_fails(self):
        lying = patch_entry(make_zip([("a.txt", PAYLOAD)]), usize=100)
        assert checks(lying)["archive_integrity"] is False

    def test_a_stored_entry_with_a_wrong_crc_fails(self):
        data = make_zip([("a.txt", b"hello")], zipfile.ZIP_STORED)
        assert checks(patch_entry(data, crc=zlib.crc32(b"other")))["archive_integrity"] is False

    def test_a_deflated_entry_with_a_wrong_crc_fails(self):
        data = make_zip([("a.txt", PAYLOAD[:500])])
        assert checks(patch_entry(data, crc=1))["archive_integrity"] is False

    def test_an_encrypted_entry_fails(self):
        data = patch_entry(make_zip([("a.txt", b"hello")], zipfile.ZIP_STORED), flags_or=0x1)
        assert checks(data)["archive_integrity"] is False

    def test_another_compression_method_fails(self):
        data = make_zip([("a.txt", PAYLOAD[:500])], zipfile.ZIP_BZIP2)
        assert checks(data)["archive_integrity"] is False


class TestUninspectedFormats:
    @pytest.mark.parametrize("name", ["a.7z", "a.rar", "a.tar", "a.gz", "a.tgz", "a.bz2", "a.xz"])
    def test_a_format_nothing_parses_fails(self, name):
        sentinel = UploadSentinel(allowed_extensions=[name[1:]], check_magic_bytes=False)
        result = sentinel.validate_bytes(b"\x1f\x8b\x08" + b"\x00" * 20, name)
        assert not result.passed
        failed = {f.check: f.severity.value for f in result.failed_checks}
        assert failed == {"content_not_inspected": "high"}

    def test_switching_content_checks_off_accepts_it(self):
        sentinel = UploadSentinel(
            allowed_extensions=[".gz"], check_magic_bytes=False, check_content=False
        )
        assert sentinel.validate_bytes(b"\x1f\x8b\x08", "a.gz").passed
