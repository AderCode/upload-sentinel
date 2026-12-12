"""A tar is recognised as tar readers recognise it: by the header checksum alone, with numbers
read as readers read them (base-256, junk after a NUL), at any 512-byte boundary in the first
8 KB (GNU tar skips blocks that are not headers)."""

from __future__ import annotations

import io
import os
import tarfile
import time
import zipfile

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators.content import _is_tar

S = UploadSentinel(blocked_extensions=[".exe"])


def _tar() -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo("hello.sh")
        info.size = 14
        tf.addfile(info, io.BytesIO(b"echo harmless\n"))
    return out.getvalue()


def _with(data: bytes, at: int, value: bytes) -> bytes:
    block = bytearray(data[:512])
    block[at : at + len(value)] = value
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block) + data[512:]


LENIENT = {
    "mode all NUL": lambda t: _with(t, 100, b"\0" * 8),
    "mode base-256": lambda t: _with(t, 100, b"\x80\0\0\0\0\0\x01\xed"),
    "size with junk after a NUL": lambda t: _with(t, 124, b"16\0zzzzzzzz\0"),
    "a text block first": lambda t: (b"meeting notes\n" * 40)[:512] + t,
}  # fmt: skip


@pytest.mark.parametrize("shape", LENIENT)
def test_a_tar_readers_accept_is_caught_under_any_name(shape):
    data = LENIENT[shape](_tar())
    found = S.validate_bytes(data, "notes.dat").failed_checks
    assert [f.check for f in found] == ["content_not_inspected"]


def test_a_tar_after_a_text_block_is_caught_inside_a_zip():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("notes.dat", LENIENT["a text block first"](_tar()))
    assert "archive_nesting" in [
        f.check for f in S.validate_bytes(out.getvalue(), "a.zip").failed_checks
    ]


def test_text_and_random_bytes_are_not_tar():
    assert not _is_tar(b"meeting notes, line\n" * 600)
    assert not _is_tar(os.urandom(8192))
    assert not _is_tar(b"\0" * 8192)


def test_looking_for_a_header_does_not_grow_with_the_file():
    def cpu(data: bytes) -> float:
        start = time.process_time()
        for _ in range(20):
            _is_tar(data)
        return time.process_time() - start

    assert cpu(b"\x80" * 4_000_000) < 3 * max(cpu(b"\x80" * 2_000_000), 0.1)
