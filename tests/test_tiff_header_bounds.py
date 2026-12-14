"""The TIFF header reader reads each byte of the file at most once, refuses repeated size tags,
and counts a tile larger than the image, so what it reports is what a decoder allocates."""

from __future__ import annotations

import io
import struct

import pytest

from tests.timing import assert_proportional
from upload_sentinel.validators.image_header import image_size


def tiff(*entries: tuple[int, int, int], extra: bytes = b"") -> bytes:
    """A little-endian TIFF with one IFD of (tag, type, value) entries, each with count 1."""
    ifd = struct.pack("<H", len(entries)) + b"".join(
        struct.pack("<HHI", tag, kind, 1) + struct.pack("<I", value) for tag, kind, value in entries
    )
    return b"II*\x00" + struct.pack("<I", 8) + ifd + struct.pack("<I", 0) + extra


def test_a_plain_tiff_is_read():
    assert image_size(".tif", tiff((256, 3, 10), (257, 3, 20))) == (10, 20)


@pytest.mark.parametrize("tag", [256, 257])
def test_a_repeated_size_tag_is_unreadable(tag):
    entries = [(256, 3, 1), (257, 3, 1), (tag, 3, 12000)]
    assert image_size(".tif", tiff(*entries)) is None


def test_a_tile_larger_than_the_image_counts():
    data = tiff((256, 3, 1), (257, 3, 1), (322, 4, 16000), (323, 4, 16000))
    assert image_size(".tif", data) == (16000, 16000)


def test_a_tile_width_without_a_tile_length_is_unreadable():
    assert image_size(".tif", tiff((256, 3, 1), (257, 3, 1), (322, 4, 16))) is None


def _overlapping(k: int, n: int) -> bytes:
    """k IFDs, each starting 12 bytes after the last and claiming n entries over one table."""
    base, slots = 8, k + n + 2
    buf = bytearray(base + 12 * slots + 16)
    for s in range(slots):
        buf[base + 2 + 12 * s : base + 14 + 12 * s] = struct.pack("<HHIHH", 0x9999, 1, 0, 0, n)
    buf[0:8] = b"II*\x00" + struct.pack("<I", base)
    buf[base : base + 2] = struct.pack("<H", n)
    for tag, s in ((256, k), (257, k + 1)):
        buf[base + 2 + 12 * s : base + 14 + 12 * s] = struct.pack("<HHIHH", tag, 3, 1, 1, n)
    for i in range(k):
        end = base + 2 + 12 * (i + n)
        buf[end : end + 4] = struct.pack("<I", base + 12 * (i + 1) if i + 1 < k else 0)
    return bytes(buf)


def test_overlapping_ifds_are_unreadable_and_quick():
    small, large = _overlapping(250, 16000), _overlapping(500, 32000)  # the large took 7 s
    assert image_size(".tif", small) is None and image_size(".tif", large) is None
    assert_proportional(lambda data: image_size(".tif", data), small, large)


def test_real_multi_page_and_tiled_tiffs_are_read():
    image = pytest.importorskip("PIL.Image")
    out = io.BytesIO()
    first, second = image.new("L", (64, 32)), image.new("L", (16, 200))
    first.save(out, format="TIFF", save_all=True, append_images=[second])
    assert image_size(".tif", out.getvalue()) == (16, 200)
    tiled = io.BytesIO()
    image.new("L", (100, 100)).save(tiled, format="TIFF", tiff_tile=(16, 16), compression="raw")
    if b"\x42\x01" in tiled.getvalue():  # Pillow wrote TileWidth
        assert image_size(".tif", tiled.getvalue()) == (100, 100)


def test_rewrite_refuses_a_tile_over_the_limit_before_decoding():
    pytest.importorskip("PIL.Image")
    from upload_sentinel.sanitizers.image import rewrite_image

    data = tiff(
        (256, 3, 1), (257, 3, 1), (258, 3, 8), (259, 3, 1), (262, 3, 1), (277, 3, 1),
        (322, 4, 16000), (323, 4, 16000), (324, 4, 200), (325, 4, 1),
        extra=b"\0",
    )  # fmt: skip
    with pytest.raises(ValueError, match="tiles"):
        rewrite_image(data, max_pixels=50_000_000)
