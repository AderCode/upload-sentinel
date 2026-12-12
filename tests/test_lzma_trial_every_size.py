"""Every LZMA-shaped header is tried by decoding, whatever its dictionary size: a Kotlin
builtins file whose header happens to name a size xz recognises is not LZMA, and a stream whose
range coder starts with zeros is recognised when its data decodes."""

from __future__ import annotations

import lzma
import struct
import time

from upload_sentinel.validators.content import _is_lzma_alone

KOTLIN = bytes.fromhex("000000030000000100000000000000070a660a066b6f746c696e0a09436c6f6e6561626c65")


def test_a_kotlin_builtins_header_is_not_lzma():
    assert struct.unpack_from("<I", KOTLIN, 1)[0] == 3 << 16  # 2^17 + 2^16, an xz size
    assert not _is_lzma_alone(KOTLIN + b"kotlin.Any\nkotlin.String\n" * 20)


def test_real_streams_with_xz_sizes_still_count():
    for preset in (0, 6, 9):
        assert _is_lzma_alone(
            lzma.compress(b"hello " * 100, format=lzma.FORMAT_ALONE, preset=preset)
        )


def test_a_cut_off_stream_counts_by_its_header():
    whole = lzma.compress(b"hello " * 1000, format=lzma.FORMAT_ALONE)
    assert _is_lzma_alone(whole[:20])


def _cpu(data: bytes) -> float:
    start = time.process_time()
    for _ in range(5):
        _is_lzma_alone(data)
    return time.process_time() - start


def test_a_zero_start_code_is_decoded_a_bounded_way():
    # Header (non-xz dictionary size), a zero start code, then zeros: decodes to one byte.
    head = b"\x5d" + struct.pack("<IQ", 0x10001, 2**64 - 1) + b"\0" * 5
    small, large = head + b"\0" * 2_000_000, head + b"\0" * 4_000_000
    assert not _is_lzma_alone(large)
    assert _cpu(large) < 3 * max(_cpu(small), 0.1)
