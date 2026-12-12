"""Archive entries are judged by the name stored in the archive and by any Unicode Path name.

An Info-ZIP Unicode Path extra field (0x7075) gives an entry a second name. Python's zipfile
reports that one, while many extractors ignore it and write the stored name. Both must pass.
"""

from __future__ import annotations

import io
import struct
import zipfile
import zlib

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip", ".txt"])
ACTIVE = UploadSentinel(allowed_extensions=[".zip"], block_active_content=True)


def unicode_path(stored: str, shown: str) -> bytes:
    body = b"\x01" + struct.pack("<I", zlib.crc32(stored.encode())) + shown.encode()
    return struct.pack("<HH", 0x7075, len(body)) + body


def make(stored: str, shown: str, data: bytes = b"hello") -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        i = zipfile.ZipInfo(stored, date_time=(2020, 1, 1, 0, 0, 0))
        i.extra = unicode_path(stored, shown)
        z.writestr(i, data)
    return b.getvalue()


def failed(sentinel: UploadSentinel, data: bytes, name: str = "a.zip") -> set[str]:
    return {f.check for f in sentinel.validate_bytes(data, name).findings if not f.passed}


def test_findings_name_both_names():
    result = S.validate_bytes(make("evil.php", "invoice.txt"), "a.zip")
    messages = [f.message for f in result.findings if f.check == "archive_dangerous_contents"]
    assert "evil.php (Unicode Path name: invoice.txt)" in messages[0]


@pytest.mark.parametrize(
    ("stored", "shown", "check"),
    [
        ("evil.php", "invoice.txt", "archive_dangerous_contents"),
        ("../../../etc/cron.d/x", "invoice.txt", "archive_path_traversal"),
        ("CON.txt", "invoice.txt", "archive_unsafe_names"),
        ("photo.png", "notes.txt", "archive_type_mismatch"),
    ],
)
def test_a_dangerous_stored_name_fails(stored, shown, check):
    assert check in failed(S, make(stored, shown))


@pytest.mark.parametrize(
    ("stored", "shown", "check"),
    [
        ("invoice.txt", "evil.php", "archive_dangerous_contents"),
        ("invoice.txt", "../../../etc/cron.d/x", "archive_path_traversal"),
    ],
)
def test_a_dangerous_unicode_path_name_still_fails(stored, shown, check):
    assert check in failed(S, make(stored, shown))


def test_a_dangerous_stored_name_fails_inside_a_nested_zip():
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("inner.zip", make("evil.php", "invoice.txt"))
    assert "archive_dangerous_contents" in failed(S, outer.getvalue())


def test_a_macro_project_under_a_stored_name_fails_active_content():
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        i = zipfile.ZipInfo("word/vbaProject.bin", date_time=(2020, 1, 1, 0, 0, 0))
        i.extra = unicode_path("word/vbaProject.bin", "word/notes.bin")
        z.writestr(i, b"\xd0\xcf\x11\xe0")
    assert "active_content" in failed(ACTIVE, package.getvalue())


def test_matching_names_pass():
    assert failed(S, make("café.txt", "café.txt")) == set()


def test_raw_utf8_name_bytes_without_the_utf8_flag_are_judged_as_utf8_too():
    # Info-ZIP on Linux writes the raw bytes; read as UTF-8 they hold U+202E (right-to-left
    # override), which read as CP437 they do not.
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("photoXXXgnp.txt", b"hi")  # ASCII, so the UTF-8 flag stays clear
    data = b.getvalue().replace(b"photoXXXgnp", b"photo\xe2\x80\xaegnp")
    assert not struct.unpack_from("<H", data, 6)[0] & 0x800
    result = UploadSentinel(allowed_extensions=[".zip"]).validate_bytes(data, "a.zip")
    assert "archive_unsafe_names" in {f.check for f in result.failed_checks}


def test_ordinary_ascii_and_utf8_names_are_unaffected():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("r\u00e9sum\u00e9.txt", b"hi")  # Python sets the UTF-8 flag for this
        z.writestr("plain.txt", b"hi")
    assert UploadSentinel(allowed_extensions=[".zip"]).validate_bytes(b.getvalue(), "a.zip").passed
