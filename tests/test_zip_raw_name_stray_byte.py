"""A ZIP entry name without the UTF-8 flag is also read as UTF-8 when it holds UTF-8, even if
another byte in it is not UTF-8: extractors write the bytes as they are."""

from __future__ import annotations

import io
import time
import zipfile

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators.active_content import _has_multibyte_utf8

S = UploadSentinel(blocked_extensions=[".exe"])


def _zip(raw_name: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("P" * len(raw_name), b"hi")
    return out.getvalue().replace(b"P" * len(raw_name), raw_name)


@pytest.mark.parametrize(
    "raw",
    [
        b"ph\xffto" + "‮gnp.txt".encode(),
        b"\xff/photo" + "‮gnp.txt".encode(),
        b"\xfe/a" + "​.txt".encode(),
    ],
)
def test_an_invisible_character_is_found_despite_a_stray_byte(raw):
    checks = [f.check for f in S.validate_bytes(_zip(raw), "a.zip").failed_checks]
    assert "archive_unsafe_names" in checks


def test_a_plain_cp437_name_is_still_fine():
    assert S.validate_bytes(_zip(b"caf\x82.txt"), "a.zip").passed


def test_looking_for_utf8_is_linear():
    def cpu(raw: bytes) -> float:
        start = time.process_time()
        for _ in range(5):
            _has_multibyte_utf8(raw)
        return time.process_time() - start

    shape = b"\xe2\x80"  # a sequence cut one byte short, again and again
    assert cpu(shape * 2_000_000) < 3 * max(cpu(shape * 1_000_000), 0.1)
