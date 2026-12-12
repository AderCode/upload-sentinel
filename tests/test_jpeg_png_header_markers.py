"""JPEG and PNG headers are read the way decoders read them: a JPEG marker that carries no
length before the frame header (a stuffed 00 byte, RSTn, a second SOI) and a second PNG IHDR
before the image data make the header unreadable, so a hidden real size cannot pass."""

from __future__ import annotations

import struct
import zlib

import pytest

from upload_sentinel.validators.image_header import image_size

SOS = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\xff\xd9"


def sof(w: int, h: int) -> bytes:
    return b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", h, w) + b"\x01\x01\x11\x00"


@pytest.mark.parametrize("marker", [b"\x00", b"\xd0", b"\x01", b"\xd8", b"\x02"])
def test_a_marker_without_a_length_before_the_frame_is_unreadable(marker):
    # The 1x1 frame header sits where a decoder scanning past the marker would not look.
    data = b"\xff\xd8\xff" + marker + b"\x00\x0f" + sof(1, 1) + sof(12000, 12000)
    assert image_size(".jpg", data) is None


def test_a_frame_header_inside_a_segment_a_decoder_skips_is_not_believed():
    # After FF 00 a decoder scans on to the APP0 at byte 6, whose 15 bytes hide the 1x1 frame
    # header that a reader taking 00 06 as a length lands on; the decoder then sees 12000x12000.
    data = b"\xff\xd8\xff\x00\x00\x06\xff\xe0\x00\x0f" + sof(1, 1) + sof(12000, 12000)
    assert image_size(".jpg", data) is None


def test_an_ordinary_jpeg_header_is_read():
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    assert image_size(".jpg", b"\xff\xd8" + app0 + sof(640, 480) + SOS) == (640, 480)


def chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def ihdr(w: int, h: int) -> bytes:
    return chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))


PNG = b"\x89PNG\r\n\x1a\n"


def test_a_second_ihdr_before_the_image_data_is_unreadable():
    data = PNG + ihdr(1, 1) + chunk(b"tEXt", b"a\0b") + ihdr(13000, 13000) + chunk(b"IDAT", b"")
    assert image_size(".png", data) is None


def test_chunks_after_the_image_data_are_not_read():
    data = PNG + ihdr(3, 4) + chunk(b"IDAT", b"") + ihdr(13000, 13000)
    assert image_size(".png", data) == (3, 4)


def test_a_real_png_and_jpeg_are_read():
    image = pytest.importorskip("PIL.Image")
    import io

    for fmt, size in (("PNG", (31, 17)), ("JPEG", (31, 17))):
        out = io.BytesIO()
        image.new("RGB", size).save(out, format=fmt, progressive=fmt == "JPEG")
        assert image_size(".png" if fmt == "PNG" else ".jpg", out.getvalue()) == size


def segment(marker: int, body: bytes) -> bytes:
    return bytes((0xFF, marker)) + struct.pack(">H", len(body) + 2) + body


@pytest.mark.parametrize("marker", [0xC8, 0xDE, *range(0xF0, 0xFE)])
def test_a_marker_decoders_disagree_on_is_unreadable(marker):
    # JPG, DHP and JPGn: one decoder skips them byte by byte and finds the 12000x12000 frame
    # header inside, another reads DHP as a frame header; only the 1x1 one follows the segment.
    data = b"\xff\xd8" + segment(marker, sof(12000, 12000)) + sof(1, 1) + SOS
    assert image_size(".jpg", data) is None


def test_a_second_frame_header_is_unreadable():
    # Pillow keeps the last frame header before the scan, a first-match reader the first.
    assert image_size(".jpg", b"\xff\xd8" + sof(1, 1) + sof(12000, 12000) + SOS) is None


def test_a_header_with_no_start_of_scan_is_unreadable():
    assert image_size(".jpg", b"\xff\xd8" + sof(1, 1) + sof(12000, 12000)) is None
