"""Image width and height from headers, never by decoding (docs/design/image-pixel-limits.md).

Hostile inputs are built by hand: a tiny file whose header claims gigapixels, frames and pages
larger than what the first header says, and every way a header can be malformed or cut short,
which must give ``None`` (the check fails closed). Real files written by Pillow cross-check the
byte offsets, and a seeded fuzz checks the reader never raises.
"""

from __future__ import annotations

import io
import random
import struct
import zlib

import pytest

from upload_sentinel.validators.image_header import image_size

# ---- hand-built headers ----------------------------------------------------------------------


def png(w: int, h: int, chunk: bytes = b"IHDR", length: int = 13) -> bytes:
    body = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    crc = struct.pack(">I", zlib.crc32(chunk + body))
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", length) + chunk + body + crc


def gif(w: int, h: int, frames=(), trailer: bool = True, gct: bool = False) -> bytes:
    flags = 0x80 if gct else 0  # 2-entry global colour table when set
    out = b"GIF89a" + struct.pack("<HHBBB", w, h, flags, 0, 0) + (b"\0" * 6 if gct else b"")
    out += b"\x21\xf9\x04\x00\x00\x00\x00\x00"  # a graphic control extension
    for left, top, fw, fh in frames:
        out += b"\x2c" + struct.pack("<HHHHB", left, top, fw, fh, 0) + b"\x02\x02\x4c\x01\x00"
    return out + (b"\x3b" if trailer else b"")


def jpeg(w: int, h: int, before: bytes = b"", sof: int = 0xC0) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    frame = b"\xff" + bytes([sof]) + struct.pack(">HBHHB", 11, 8, h, w, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + before + frame + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"


def bmp(w: int, h: int, dib: int = 40) -> bytes:
    head = b"BM" + struct.pack("<IHHI", 0, 0, 0, 54)
    if dib == 12:
        return head + struct.pack("<IHHHH", 12, w, h, 1, 24)
    return head + struct.pack("<IiiHH", dib, w, h, 1, 24) + b"\0" * (dib - 16)


def riff(chunk: bytes, body: bytes) -> bytes:
    return (
        b"RIFF"
        + struct.pack("<I", 4 + 8 + len(body))
        + b"WEBP"
        + chunk
        + struct.pack("<I", len(body))
        + body
    )


def webp_vp8x(w: int, h: int) -> bytes:
    return riff(
        b"VP8X", b"\x10\0\0\0" + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
    )


def webp_vp8(w: int, h: int, start: bytes = b"\x9d\x01\x2a") -> bytes:
    return riff(b"VP8 ", b"\0\0\0" + start + struct.pack("<HH", w, h) + b"\0" * 8)


def webp_vp8l(w: int, h: int) -> bytes:
    return riff(b"VP8L", b"\x2f" + struct.pack("<I", (w - 1) | (h - 1) << 14) + b"\0" * 4)


def tiff(pages, big_endian: bool = False, loop: bool = False, kind: int = 4, drop=()) -> bytes:
    e = ">" if big_endian else "<"
    out = bytearray((b"MM\x00*" if big_endian else b"II*\x00") + struct.pack(e + "I", 8))
    for i, (w, h) in enumerate(pages):
        entries = [(t, v) for t, v in ((256, w), (257, h)) if t not in drop]
        out += struct.pack(e + "H", len(entries))
        for tag, value in entries:
            field = struct.pack(e + "HHI", tag, kind, 1)
            field += struct.pack(e + "HH", value, 0) if kind == 3 else struct.pack(e + "I", value)
            out += field
        last = i == len(pages) - 1
        nxt = 8 if (last and loop) else (0 if last else len(out) + 4)
        out += struct.pack(e + "I", nxt)
    return bytes(out)


# ---- measurement ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ext", "data", "size"),
    [
        (".png", png(60000, 60000), (60000, 60000)),  # 3.6 gigapixels in 33 bytes
        (".png", png(1, 1), (1, 1)),
        (".gif", gif(10, 10), (10, 10)),
        (".gif", gif(10, 10, gct=True), (10, 10)),
        (".gif", gif(10, 10, frames=[(60000, 0, 1, 1)]), (60001, 10)),  # frame past the screen
        (".gif", gif(10, 10, frames=[(0, 0, 5, 5), (0, 50000, 2, 2)]), (10, 50002)),
        (".jpg", jpeg(8000, 6000), (8000, 6000)),
        (".jpeg", jpeg(64, 32, sof=0xC2), (64, 32)),  # progressive
        (".jpg", jpeg(5, 7, before=b"\xff\xff\xff\xe1\x00\x02"), (5, 7)),  # fill bytes, empty APP1
        (".bmp", bmp(640, 480), (640, 480)),
        (".bmp", bmp(640, -480), (640, 480)),  # top-down
        (".bmp", bmp(300, 200, dib=12), (300, 200)),
        (".bmp", bmp(10, 10, dib=124), (10, 10)),  # BITMAPV5HEADER
        (".webp", webp_vp8x(16777216, 1), (16777216, 1)),
        (".webp", webp_vp8(1234, 567), (1234, 567)),
        (".webp", webp_vp8l(16384, 16384), (16384, 16384)),
        (".tif", tiff([(100, 50)]), (100, 50)),
        (".tiff", tiff([(100, 50)], big_endian=True), (100, 50)),
        (".tif", tiff([(100, 50)], kind=3), (100, 50)),
        (".tif", tiff([(10, 10), (60000, 60000)]), (60000, 60000)),  # largest page counts
    ],
)
def test_size_is_read_from_the_header(ext, data, size):
    assert image_size(ext, data) == size


UNREADABLE = {
    "png_wrong_signature": (".png", b"\x89PNX" + png(1, 1)[4:]),
    "png_first_chunk_not_ihdr": (".png", png(1, 1, chunk=b"IDAT")),
    "png_ihdr_wrong_length": (".png", png(1, 1, length=12)),
    "png_zero_width": (".png", png(0, 10)),
    "gif_no_trailer": (".gif", gif(10, 10, trailer=False)),
    "gif_unknown_block": (".gif", gif(10, 10)[:-1] + b"\x99\x3b"),
    "gif_bad_signature": (".gif", b"GIF90a" + gif(1, 1)[6:]),
    "jpeg_scan_before_frame": (".jpg", b"\xff\xd8\xff\xda\x00\x08" + b"\0" * 6),
    "jpeg_end_before_frame": (".jpg", b"\xff\xd8\xff\xd9"),
    "jpeg_height_from_dnl": (".jpg", jpeg(10, 0)),
    "jpeg_not_a_marker": (".jpg", b"\xff\xd8\x00\x00"),
    "jpeg_length_below_two": (".jpg", b"\xff\xd8\xff\xe0\x00\x01"),
    "bmp_dib_20": (".bmp", bmp(10, 10, dib=20)),
    "bmp_zero_width": (".bmp", bmp(0, 10)),
    "bmp_negative_width": (".bmp", bmp(-10, 10)),
    "webp_unknown_chunk": (".webp", riff(b"VP9 ", b"\0" * 10)),
    "webp_vp8_no_start_code": (".webp", webp_vp8(10, 10, start=b"\0\0\0")),
    "webp_vp8l_no_signature": (".webp", webp_vp8l(10, 10)[:20] + b"\0" + webp_vp8l(10, 10)[21:]),
    "tiff_ifd_loop": (".tif", tiff([(10, 10)], loop=True)),
    "tiff_bigtiff": (".tif", b"II+\x00" + b"\0" * 12),
    "tiff_missing_length": (".tif", tiff([(10, 10)], drop=(257,))),
    "tiff_wrong_type": (".tif", tiff([(10, 10)], kind=2)),
    "not_an_image_ext": (".svg", png(1, 1)),
}


@pytest.mark.parametrize("name", UNREADABLE)
def test_unreadable_headers_give_none(name):
    ext, data = UNREADABLE[name]
    assert image_size(ext, data) is None


@pytest.mark.parametrize(
    ("ext", "data"),
    [
        (".png", png(5, 5)),
        (".gif", gif(5, 5, frames=[(0, 0, 5, 5)])),
        (".jpg", jpeg(5, 5)),
        (".bmp", bmp(5, 5)),
        (".webp", webp_vp8x(5, 5)),
        (".tif", tiff([(5, 5), (6, 6)])),
    ],
)
def test_every_cut_short_header_gives_none_or_a_size_never_an_error(ext, data):
    for n in range(len(data)):
        assert image_size(ext, data[:n]) in (None, image_size(ext, data))


@pytest.mark.parametrize(
    ("ext", "data", "cut"),
    [
        (".png", png(5, 5), 23),  # height ends at byte 24
        (".jpg", jpeg(5, 5), 2 + 18 + 8),  # inside the frame header's width
        (".bmp", bmp(5, 5), 25),  # height ends at byte 26
        (".webp", webp_vp8x(5, 5), 29),  # height ends at byte 30
        (".tif", tiff([(5, 5)]), 12),  # inside the first IFD entry
    ],
)
def test_a_header_cut_inside_its_size_is_unreadable(ext, data, cut):
    assert image_size(ext, data[:cut]) is None


def test_seeded_fuzz_never_raises():
    rng = random.Random(4321)  # noqa: S311 - a reproducible fuzz, not security
    seeds = [png(5, 5), gif(5, 5, frames=[(0, 0, 5, 5)]), jpeg(5, 5), bmp(5, 5), webp_vp8l(5, 5),
             tiff([(5, 5)]), tiff([(5, 5)], big_endian=True)]  # fmt: skip
    exts = [".png", ".gif", ".jpg", ".bmp", ".webp", ".tif", ".tif"]
    for _ in range(4000):
        i = rng.randrange(len(seeds))
        data = bytearray(seeds[i])
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        result = image_size(exts[i], bytes(data))
        assert result is None or (result[0] > 0 and result[1] > 0)


# ---- real files ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fmt", "ext", "mode", "options"),
    [
        ("PNG", ".png", "RGBA", {}),
        ("PNG", ".png", "1", {}),
        ("GIF", ".gif", "P", {}),
        ("JPEG", ".jpg", "RGB", {}),
        ("JPEG", ".jpg", "CMYK", {}),
        ("JPEG", ".jpg", "RGB", {"progressive": True}),
        ("BMP", ".bmp", "RGB", {}),
        ("WEBP", ".webp", "RGB", {"lossless": False}),
        ("WEBP", ".webp", "RGBA", {"lossless": True}),
        ("TIFF", ".tif", "RGB", {"compression": "tiff_lzw"}),
    ],
)
@pytest.mark.parametrize("size", [(1, 1), (255, 256), (1000, 17), (3, 2000)])
def test_matches_files_written_by_pillow(fmt, ext, mode, options, size):
    image = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    image.new(mode, size).save(buf, fmt, **options)
    assert image_size(ext, buf.getvalue()) == size
