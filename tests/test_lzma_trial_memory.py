"""Recognising a raw LZMA stream never reserves its dictionary: the trial decode uses one of at
most 8 MiB whatever the header says, so a large declared size neither costs memory nor, by
itself, makes a file count as LZMA."""

from __future__ import annotations

import lzma
import os
import struct
import subprocess
import sys

import pytest

from upload_sentinel.validators import content

BODY = lzma.compress(os.urandom(300), format=lzma.FORMAT_ALONE)


def with_dict(size: int) -> bytes:
    return BODY[:1] + struct.pack("<I", size) + BODY[5:]


@pytest.mark.parametrize("size", [0x00FF0001, 0x7FFF0001, 0xFFFFFFFE])
def test_a_huge_dictionary_is_tried_with_a_small_one(size, monkeypatch):
    real = content.lzma.LZMADecompressor
    seen = []

    def small(*args, **kwargs):
        seen.extend(f["dict_size"] for f in kwargs.get("filters", []))
        return real(*args, **kwargs)

    monkeypatch.setattr(content.lzma, "LZMADecompressor", small)
    assert content._is_lzma_alone(with_dict(size))
    assert seen and max(seen) <= 8 << 20


def strip_first_tiff(pixels: bytes, width: int) -> bytes:
    # The layout ImageMagick writes for an uncompressed image: header, pixel strip, then the
    # IFD, so the IFD offset is large and the header's bytes look like an LZMA dictionary size.
    height = len(pixels) // width
    entries = [(256, 3, width), (257, 3, height), (258, 3, 8), (259, 3, 1), (262, 3, 1),
               (273, 4, 8), (277, 3, 1), (278, 3, height), (279, 4, len(pixels))]  # fmt: skip
    ifd = struct.pack("<H", len(entries))
    ifd += b"".join(struct.pack("<HHII", tag, kind, 1, value) for tag, kind, value in entries)
    return b"II*\x00" + struct.pack("<I", 8 + len(pixels)) + pixels + ifd + b"\0" * 4


def test_an_uncompressed_strip_first_tiff_is_not_lzma():
    pixels = bytes([1, 2, 0, 0, 0, 0, 5, 6, 7, 8]) + bytes((i * 7) % 251 + 1 for i in range(246))
    data = strip_first_tiff(pixels, 16)
    assert struct.unpack_from("<I", data, 1)[0] > 8 << 20  # a dictionary too large to reserve
    assert not content._is_lzma_alone(data)
    from upload_sentinel import UploadSentinel

    assert UploadSentinel(allowed_extensions=[".tif"]).validate_bytes(data, "a.tif").passed


def test_a_small_unusual_dictionary_is_still_tried():
    assert content._is_lzma_alone(with_dict(0x00100001))  # 1 MiB + 1, decodes cleanly


def test_running_out_of_memory_in_the_trial_fails_closed(monkeypatch):
    class Exhausted:
        def __init__(self, *_a, **_k):
            pass

        def decompress(self, *_a):
            raise MemoryError

    monkeypatch.setattr(content.lzma, "LZMADecompressor", Exhausted)
    assert content._is_lzma_alone(with_dict(0x00100001))


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS is reliable on Linux")
def test_a_330_byte_file_is_checked_under_a_memory_limit(tmp_path):
    data = tmp_path / "a.txt"
    data.write_bytes(with_dict(0xFFFFFFFE))
    code = (
        "import resource, sys; resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30));"
        "from upload_sentinel import UploadSentinel;"
        "r = UploadSentinel(allowed_extensions=['.txt']).validate(sys.argv[1]);"
        "print(sorted(f.check for f in r.failed_checks))"
    )
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, str(data)], capture_output=True, text=True, check=False
    )
    assert out.returncode == 0, out.stderr
    assert "content_not_inspected" in out.stdout
