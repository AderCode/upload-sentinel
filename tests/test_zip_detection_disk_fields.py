"""A ZIP is recognised by its end record whatever that record's disk numbers say.

Lenient readers open a ZIP whose end record names a disk other than 0 when its central
directory is where the record says. Detection must follow them; the canonical-ZIP rules then
reject the archive.
"""

from __future__ import annotations

import io
import os
import struct
import zipfile

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".txt", ".zip", ".bin"])


def zip_bytes(**files: bytes) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return b.getvalue()


def set_disks(data: bytes, disk: int) -> bytes:
    p = data.rfind(b"PK\x05\x06")
    return data[: p + 4] + struct.pack("<HH", disk, disk) + data[p + 8 :]


def failed(data: bytes, name: str) -> set[str]:
    return {f.check for f in S.validate_bytes(data, name).findings if not f.passed}


PAYLOAD = zip_bytes(**{"shell.jsp": b"<% x %>" * 50})
PREFIX = b"plain text notes\n" * 40  # longer than the 512-byte header window


def test_appended_zip_with_disk_fields_one_is_found():
    assert "archive_integrity" in failed(PREFIX + set_disks(PAYLOAD, 1), "notes.txt")


def test_appended_zip64_marker_disks_still_found():
    assert "archive_integrity" in failed(PREFIX + set_disks(PAYLOAD, 0xFFFF), "notes.txt")


def test_zip_with_disk_fields_one_inside_a_zip_is_found():
    outer = zip_bytes(**{"notes.txt": PREFIX + set_disks(PAYLOAD, 1)})
    assert "archive_integrity" in failed(outer, "a.zip")


def test_a_big_entry_whose_directory_is_before_the_tail_is_found():
    # The central directory sits further back than the last 65,557 bytes of the entry.
    big = zip_bytes(**{f"f{i:04}.txt": b"" for i in range(3000)})
    outer = zip_bytes(**{"notes.txt": PREFIX + set_disks(big, 1)})
    assert "archive_integrity" in failed(outer, "a.zip")


def test_an_end_record_signature_in_random_bytes_is_not_a_zip():
    rng = os.urandom(5000)
    junk = (
        rng[:3000]
        + b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 1, 1, 2, 2, 999, 123, 0)
        + rng[3000:3100]
    )
    assert failed(junk, "data.bin") == set()
