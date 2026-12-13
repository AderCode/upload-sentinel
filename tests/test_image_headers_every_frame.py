"""Every size a decoder may use is read: a JPEG frame header after the first scan, a WebP
bitstream or animation frame larger than the canvas, and TIFF SubIFDs."""

from __future__ import annotations

import io
import struct

import pytest

from tests.timing import assert_proportional
from upload_sentinel.validators.image_header import image_size

SOS = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"


def sof(w: int, h: int) -> bytes:
    return b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", h, w) + b"\x01\x01\x11\x00"


def test_a_frame_header_after_the_first_scan_is_unreadable():
    data = b"\xff\xd8" + sof(16, 16) + SOS + b"\x12\xff\x00\x34" + sof(12000, 12000) + SOS
    assert image_size(".jpg", data) is None


def test_data_after_the_end_of_the_image_is_not_read():
    second = b"\xff\xd8" + sof(12000, 12000) + SOS + b"\xff\xd9"
    data = b"\xff\xd8" + sof(16, 16) + SOS + b"\x12\xff\xd0\x34\xff\xd9" + second
    assert image_size(".jpg", data) == (16, 16)


def _riff(*chunks: bytes) -> bytes:
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _chunk(kind: bytes, data: bytes) -> bytes:
    return kind + struct.pack("<I", len(data)) + data + (b"\0" if len(data) % 2 else b"")


def _vp8x(w: int, h: int) -> bytes:
    return _chunk(b"VP8X", bytes(4) + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little"))


def _vp8l(w: int, h: int) -> bytes:
    return _chunk(b"VP8L", b"\x2f" + struct.pack("<I", (w - 1) | ((h - 1) << 14)) + bytes(5))


def test_a_webp_bitstream_larger_than_its_canvas_is_unreadable():
    assert image_size(".webp", _riff(_vp8x(16, 16), _vp8l(9000, 9000))) is None


def test_an_animation_frame_larger_than_its_canvas_is_unreadable():
    frame = bytes(6) + (8999).to_bytes(3, "little") * 2 + bytes(4) + _vp8l(16, 16)
    assert image_size(".webp", _riff(_vp8x(16, 16), _chunk(b"ANMF", frame))) is None


def test_real_webp_files_are_read():
    image = pytest.importorskip("PIL.Image")
    frames = [image.new("RGBA", (120, 80), (i * 40, 0, 0, 128)) for i in range(3)]
    for kw in ({"lossless": True}, {"quality": 50}):
        out = io.BytesIO()
        frames[0].save(out, "WEBP", save_all=True, append_images=frames[1:], **kw)
        assert image_size(".webp", out.getvalue()) == (120, 80)


def _tiff_with_subifd(w: int, h: int) -> bytes:
    out = bytearray(b"II*\x00" + struct.pack("<I", 8))
    out += struct.pack("<H", 3) + struct.pack("<HHII", 256, 4, 1, 16)
    out += struct.pack("<HHII", 257, 4, 1, 16) + struct.pack("<HHII", 330, 4, 1, 50)
    out += struct.pack("<I", 0)
    out += struct.pack("<H", 2) + struct.pack("<HHII", 256, 4, 1, w)
    out += struct.pack("<HHII", 257, 4, 1, h) + struct.pack("<I", 0)
    return bytes(out)


def test_a_tiff_subifd_is_a_page():
    assert image_size(".tif", _tiff_with_subifd(9000, 9000)) == (9000, 9000)


def test_a_subifd_that_points_back_is_unreadable():
    data = bytearray(_tiff_with_subifd(9000, 9000))
    data[8 + 2 + 24 + 8 : 8 + 2 + 24 + 12] = struct.pack("<I", 8)  # the SubIFD is IFD0 again
    assert image_size(".tif", bytes(data)) is None


def _repeat(data: bytes, ext: str) -> None:
    for _ in range(5):
        image_size(ext, data)


@pytest.mark.parametrize("filler", [b"\xff", b"\xff\x00", b"\xff\xd0", b"\xff\xff\x00"])
def test_reading_scan_data_is_linear(filler):
    def make(n: int) -> bytes:
        return b"\xff\xd8" + sof(16, 16) + SOS + filler * (n // len(filler))

    small, large = make(2_000_000), make(4_000_000)
    assert_proportional(_repeat, small, large, ".jpg")


def test_reading_webp_chunks_is_linear():
    def make(n: int) -> bytes:
        return _riff(_vp8x(16, 16), *[_chunk(b"XMP ", b"")] * (n // 8))

    small, large = make(400_000), make(800_000)
    assert_proportional(_repeat, small, large, ".webp")
