"""tar headers with an empty first name, and Unix compress data with any flag byte, are
recognised as archives nothing here parses, under any name."""

from __future__ import annotations

import io
import tarfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".dat"])


def _failed(data: bytes) -> set[str]:
    return {f.check for f in S.validate_bytes(data, "a.dat").failed_checks}


@pytest.mark.parametrize("fmt", [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_tars_with_long_names_are_recognised(fmt):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=fmt) as t:
        info = tarfile.TarInfo("d/" + "x" * 120 + "/run.sh")  # too long: a long-name record
        info.size = 2
        t.addfile(info, io.BytesIO(b"hi"))
    assert "content_not_inspected" in _failed(b.getvalue())


def test_a_v7_tar_with_an_empty_first_name_is_recognised():
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        info = tarfile.TarInfo("x" * 150)
        info.size = 2
        t.addfile(info, io.BytesIO(b"hi"))
    data = bytearray(b.getvalue())
    data[0:100] = b"\0" * 100  # empty name in the long-name header
    data[257:265] = b"\0" * 8  # no ustar magic: an old V7 header
    data[148:156] = b"        "
    data[148:156] = b"%06o\0 " % sum(data[:512])
    assert "content_not_inspected" in _failed(bytes(data))


@pytest.mark.parametrize("flags", [0x09, 0x0C, 0x10, 0x30, 0x90, 0xB0])
def test_unix_compress_with_any_flag_byte_is_recognised(flags):
    assert "content_not_inspected" in _failed(bytes([0x1F, 0x9D, flags]) + b"\x00" * 64)


def test_ordinary_data_is_not_mistaken_for_either():
    assert not _failed(b"\x00" * 1024)
    assert not _failed(b"plain text\n" * 100)
