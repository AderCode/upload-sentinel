"""Recognising a raw LZMA stream never reserves its dictionary: a header naming a dictionary
too large to try counts as LZMA (fail closed), and the trial decode has a memory limit."""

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
def test_a_huge_dictionary_is_lzma_without_decoding(size, monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("the trial decode must not run")

    monkeypatch.setattr(content.lzma, "LZMADecompressor", refuse)
    assert content._is_lzma_alone(with_dict(size))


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
