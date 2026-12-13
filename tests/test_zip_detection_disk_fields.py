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


def test_following_a_directory_back_does_not_hold_the_entry_in_memory():
    import random
    import tracemalloc

    rng = random.Random(1)  # noqa: S311
    block = rng.randbytes(16384)
    body = b"".join(block + rng.randbytes(200) for _ in range(1900))  # ~31 MB, compresses ~47x
    # An end record pointing 31 MB back, at bytes that are not a central directory.
    end = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 1, 1, len(body) - 1000, 0, 0)
    outer = zip_bytes(**{"data.bin": body + end})
    tracemalloc.start()
    try:
        S.validate_bytes(outer, "a.zip")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 16_000_000


def test_many_end_records_pointing_far_back_cost_one_pass():
    import random
    import time

    # Thousands of end records in an entry's last 64 KB, each sending the reader 70 KB back,
    # into text that inflates slowly. Read once per record, this took minutes.
    rng = random.Random(1)  # noqa: S311
    body = bytes(rng.choices(b"abcdefghijklmnopqrstuvwxyz ", k=12 << 20))
    record = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 1, 1, 70_000, 0, 0)
    outer = zip_bytes(**{"notes.txt": body + record * 2900})
    start = time.perf_counter()
    S.validate_bytes(outer, "a.zip")
    assert time.perf_counter() - start < 5.0


def test_a_central_directory_far_back_among_decoys_is_still_found():
    inner = set_disks(zip_bytes(**{f"f{i:04}.txt": b"" for i in range(3000)}), 1)
    decoys = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 1, 1, 70_000, 0, 0)
    p = inner.rfind(b"PK\x05\x06")
    entry = PREFIX + inner[:p] + decoys * 50 + inner[p:]
    # The real end record is last; the decoys lead nowhere. Fix its directory offset so the
    # record still points at the central directory through the decoys.
    cd_size = struct.unpack_from("<I", entry, len(entry) - 22 + 12)[0]
    entry = (
        entry[: len(entry) - 22 + 12]
        + struct.pack("<I", cd_size + len(decoys) * 50)
        + entry[len(entry) - 22 + 16 :]
    )
    outer = zip_bytes(**{"notes.txt": entry})
    assert "archive_integrity" in failed(outer, "a.zip")


UNREAL = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 1, 1, 0x7FFFFFF0, 0x7FFFFFF0, 0)


def test_up_to_64_unreal_end_records_are_each_judged():
    assert failed(os.urandom(3000) + UNREAL * 64, "data.bin") == set()


def test_more_than_64_end_records_make_it_a_zip():
    # Past 64 signatures each one is not judged: the data is taken to be a ZIP, which it is not.
    assert "archive_integrity" in failed(os.urandom(3000) + UNREAL * 65, "data.bin")
    assert "archive_integrity" in failed(os.urandom(3000) + b"PK\x05\x06" * 71, "data.bin")
    inner = zip_bytes(**{"data.bin": os.urandom(3000) + UNREAL * 65})
    assert "archive_integrity" in failed(inner, "a.zip")


def test_entries_full_of_end_records_are_quick():
    import time

    # Every entry's last 64 KB is end record signatures; judging each one took seconds.
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for i in range(400):
            z.writestr(f"f{i}.bin", (b"PK\x05\x06" * 17000)[:65557])
        z.writestr("pad.bin", os.urandom(400 * 656))
    start = time.process_time()
    S.validate_bytes(b.getvalue(), "a.zip")
    assert time.process_time() - start < 1.0
