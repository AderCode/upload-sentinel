"""Archive formats nothing here parses fail as not inspected under any name."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import random
import tarfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".txt", ".csv", ".bin", ".log"])


def _tar(gz: bool = False) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz" if gz else "w") as t:
        data = b"<?php system($_GET[1]);"
        info = tarfile.TarInfo("../../evil.php")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return b.getvalue()


SAMPLES = {
    "tar.gz": _tar(gz=True),
    "tar": _tar(),
    "gzip": gzip.compress(b"a,b\n" * 50),
    "bzip2": bz2.compress(b"a,b\n" * 50),
    "xz": lzma.compress(b"a,b\n" * 50),
    "7z": bytes.fromhex("377abcaf271c0004") + bytes(24),
    "rar4": b"Rar!\x1a\x07\x00" + bytes(24),
    "rar5": b"Rar!\x1a\x07\x01\x00" + bytes(24),
    "zstd": bytes.fromhex("28b52ffd") + bytes(16),
    "cab": b"MSCF" + bytes(32),
    "lzip": b"LZIP\x01" + bytes(16),
    "compress": bytes.fromhex("1f9d90") + bytes(16),
    "iso": bytes(32769) + b"CD001" + bytes(64),
}


@pytest.mark.parametrize("kind", sorted(SAMPLES))
@pytest.mark.parametrize("name", ["notes.txt", "data.csv"])
def test_renamed_archive_fails_as_not_inspected(kind, name):
    result = S.validate_bytes(SAMPLES[kind], name)
    assert not result.passed, kind
    assert [f.check for f in result.findings if not f.passed] == ["content_not_inspected"]


def test_text_that_starts_like_bzip2_is_not_an_archive():
    assert S.validate_bytes(b"BZh91 is a part number\n", "a.txt").passed


def test_text_mentioning_ustar_elsewhere_passes():
    assert S.validate_bytes(b"ustar " * 100, "a.txt").passed


def test_random_binary_is_not_taken_for_an_archive():
    rng = random.Random(11)  # noqa: S311
    for _ in range(200):
        data = rng.randbytes(40_000)
        if data[:2] in (b"\x1f\x8b", b"\x1f\x9d"):
            continue
        assert S.validate_bytes(data, "blob.bin").passed
