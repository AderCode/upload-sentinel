"""Image width and height from the file header, without decoding any pixel data.

Implements the "Image dimensions" rules of spec/SPEC.md (§4.6). Every read is bounds-checked:
anything that runs past the data, does not match the format, or gives a width or height of 0
makes the header unreadable, and ``image_size`` returns ``None`` (the caller fails closed).
"""

from __future__ import annotations

import re
import struct
from typing import cast

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_JPEG_SOF = frozenset(
    (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF)
)
# Markers that may come before the start of scan, each with a length: the frame headers, DHT,
# DAC, the table and restart-interval markers, DNL, EXP, APPn and COM. Anything else there is
# unreadable: 00, a stuffed byte decoders scan past; RSTn; TEM; reserved; a second SOI; and
# JPG (C8), DHP (DE) and JPGn (F0-FD), which decoders disagree on (one reads DHP as a frame
# header, one skips JPG and JPGn byte by byte, libjpeg refuses them).
_JPEG_UNAGREED = frozenset({0xC8, 0xDE})
_JPEG_WITH_LENGTH = frozenset({*range(0xC0, 0xD0), *range(0xDB, 0xF0), 0xFE}) - _JPEG_UNAGREED
_JPEG_SOS = 0xDA
# The next marker in scan data: FF (any fill FFs) and a byte that is not 00, D0-D7 or FF.
# Starting only at the first FF of a run, so a long run of FF is crossed once, not once per byte.
_JPEG_NEXT_MARKER = re.compile(rb"(?<!\xff)\xff++([^\x00\xd0-\xd7\xff])")
_JPEG_FILL = re.compile(rb"\xff*+")
_MAX_GIF_BLOCKS = 100_000
_MAX_JPEG_SEGMENTS = 10_000
_MAX_WEBP_CHUNKS = 100_000
_MAX_TIFF_IFDS = 1_000
_TIFF_SIZE_TAGS = (256, 257, 322, 323)  # ImageWidth, ImageLength, TileWidth, TileLength
_TIFF_SUBIFDS = 330


class _UnreadableError(Exception):
    """The header does not follow the format; the image's size cannot be trusted."""


def _u(data: bytes, offset: int, fmt: str) -> int:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise _UnreadableError
    value: int = struct.unpack_from(fmt, data, offset)[0]
    return value


def _png(data: bytes) -> tuple[int, int]:
    """IHDR first; then the chunks up to the first IDAT (or the end of the data) are walked,
    since a decoder takes the size from a later IHDR: a second one makes it unreadable."""
    if data[:8] != _PNG_SIGNATURE or _u(data, 8, ">I") != 13 or data[12:16] != b"IHDR":
        raise _UnreadableError
    size = _u(data, 16, ">I"), _u(data, 20, ">I")
    p = 8 + 12 + 13
    while p + 8 <= len(data):
        length = _u(data, p, ">I")
        kind = data[p + 4 : p + 8]
        if kind == b"IDAT":
            break
        if kind == b"IHDR":
            raise _UnreadableError
        p += 12 + length
    return size


def _gif_sub_blocks(data: bytes, p: int) -> int:
    """Skip sub-blocks (a size byte, then that many bytes) up to and past the 0 terminator."""
    while True:
        n = _u(data, p, "B")
        p += 1
        if n == 0:
            return p
        p += n


def _gif(data: bytes) -> tuple[int, int]:
    if data[:6] not in (b"GIF87a", b"GIF89a"):
        raise _UnreadableError
    w, h = _u(data, 6, "<H"), _u(data, 8, "<H")
    flags = _u(data, 10, "B")
    p = 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
    for _ in range(_MAX_GIF_BLOCKS):
        block = _u(data, p, "B")
        if block == 0x3B:  # trailer
            return w, h
        if block == 0x21:  # extension: label byte, then sub-blocks
            _u(data, p + 1, "B")
            p = _gif_sub_blocks(data, p + 2)
        elif block == 0x2C:  # image: a frame can reach past the logical screen
            left, top = _u(data, p + 1, "<H"), _u(data, p + 3, "<H")
            fw, fh = _u(data, p + 5, "<H"), _u(data, p + 7, "<H")
            local = _u(data, p + 9, "B")
            w, h = max(w, left + fw), max(h, top + fh)
            p += 10 + (3 << ((local & 7) + 1) if local & 0x80 else 0)
            _u(data, p, "B")  # LZW minimum code size
            p = _gif_sub_blocks(data, p + 1)
        else:
            raise _UnreadableError
    raise _UnreadableError


def _jpeg(data: bytes) -> tuple[int, int]:
    # Read every segment up to the start of scan, and require exactly one frame header: a decoder
    # that keeps the last frame header it saw must get the same size as one that keeps the first.
    if data[:2] != b"\xff\xd8":
        raise _UnreadableError
    p = 2
    size: tuple[int, int] | None = None
    for _ in range(_MAX_JPEG_SEGMENTS):
        if _u(data, p, "B") != 0xFF:
            raise _UnreadableError
        # Fill bytes, crossed in one step however many (the pattern matches at every position).
        p = cast("re.Match[bytes]", _JPEG_FILL.match(data, p)).end()
        marker = _u(data, p, "B")
        p += 1
        if marker == _JPEG_SOS:
            if size is None:
                raise _UnreadableError
            _jpeg_rest(data, p)
            return size
        if marker not in _JPEG_WITH_LENGTH:
            raise _UnreadableError
        length = _u(data, p, ">H")
        if length < 2:
            raise _UnreadableError
        if marker in _JPEG_SOF:
            if size is not None:
                raise _UnreadableError
            size = _u(data, p + 5, ">H"), _u(data, p + 3, ">H")  # precision at p+2
        p += length
    raise _UnreadableError


def _jpeg_rest(data: bytes, p: int) -> None:
    """From the first start of scan to the end of the image (EOI, or the end of the data): no
    other frame header. Some decoders take a frame header after the first scan as a new size.
    Inside scan data FF 00 is a stuffed byte, FF D0-D7 a restart marker and FF FF fill, so the
    next marker is found with one search; segments between scans are skipped by their length.
    Data after EOI (a second image in MPO files and motion photos) is not read."""
    for _ in range(_MAX_JPEG_SEGMENTS):
        m = _JPEG_NEXT_MARKER.search(data, p)
        if m is None:
            return
        marker, p = m[1][0], m.end()
        if marker == 0xD9:  # EOI
            return
        if marker in _JPEG_SOF or marker in _JPEG_UNAGREED or 0xF0 <= marker <= 0xFD:
            raise _UnreadableError
        length = _u(data, p, ">H")
        if length < 2:
            raise _UnreadableError
        p += length
    raise _UnreadableError


def _bmp(data: bytes) -> tuple[int, int]:
    if data[:2] != b"BM":
        raise _UnreadableError
    dib = _u(data, 14, "<I")
    if dib == 12:
        return _u(data, 18, "<H"), _u(data, 20, "<H")
    if dib >= 40:
        w = _u(data, 18, "<i")
        if w <= 0:
            raise _UnreadableError
        return w, abs(_u(data, 22, "<i"))
    raise _UnreadableError


def _webp(data: bytes) -> tuple[int, int]:
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise _UnreadableError
    chunk = data[12:16]
    if chunk == b"VP8X":
        # 24-bit fields, each stored as the value minus one
        w = int.from_bytes(_slice(data, 24, 3), "little") + 1
        h = int.from_bytes(_slice(data, 27, 3), "little") + 1
        # Some decoders size the picture by its bitstream, not the canvas: every frame and
        # bitstream must fit inside the canvas.
        first = 20 + _u(data, 16, "<I") + (_u(data, 16, "<I") & 1)  # after the VP8X chunk
        for fw, fh in _webp_frames(data, first, len(data), 0):
            if fw > w or fh > h:
                raise _UnreadableError
        return w, h
    if chunk in (b"VP8 ", b"VP8L"):
        return _webp_bitstream(chunk, data, 20)
    raise _UnreadableError


def _webp_bitstream(kind: bytes, data: bytes, at: int) -> tuple[int, int]:
    """The size a VP8 or VP8L bitstream starting at ``at`` declares."""
    if kind == b"VP8 ":
        if _slice(data, at + 3, 3) != b"\x9d\x01\x2a":
            raise _UnreadableError
        return _u(data, at + 6, "<H") & 0x3FFF, _u(data, at + 8, "<H") & 0x3FFF
    if _u(data, at, "B") != 0x2F:
        raise _UnreadableError
    b = _u(data, at + 1, "<I")
    return (b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1


def _webp_frames(data: bytes, at: int, end: int, depth: int) -> list[tuple[int, int]]:
    """The sizes of every VP8/VP8L bitstream and ANMF frame in the chunks from ``at`` to
    ``end`` (an ANMF frame's own chunks included)."""
    sizes: list[tuple[int, int]] = []
    for _ in range(_MAX_WEBP_CHUNKS):
        if at + 8 > end:
            return sizes
        kind, length = data[at : at + 4], _u(data, at + 4, "<I")
        body = at + 8
        if body + length > end:
            raise _UnreadableError  # a chunk that runs past its container
        if kind in (b"VP8 ", b"VP8L"):
            sizes.append(_webp_bitstream(kind, data, body))
        elif kind == b"ANMF":
            if depth:
                raise _UnreadableError  # frames do not nest
            fw = int.from_bytes(_slice(data, body + 6, 3), "little") + 1
            fh = int.from_bytes(_slice(data, body + 9, 3), "little") + 1
            sizes.append((fw, fh))
            sizes.extend(_webp_frames(data, body + 16, body + length, depth + 1))
        at = body + length + (length & 1)
    raise _UnreadableError


def _slice(data: bytes, offset: int, n: int) -> bytes:
    if offset + n > len(data):
        raise _UnreadableError
    return data[offset : offset + n]


def _tiff(data: bytes) -> tuple[int, int]:
    if data[:4] == b"II*\x00":
        e = "<"
    elif data[:4] == b"MM\x00*":
        e = ">"
    else:  # includes BigTIFF (43), which is not read
        raise _UnreadableError
    queue = [_u(data, 4, e + "I")]  # IFDs to read: the main chain, then every SubIFD
    spans: list[tuple[int, int]] = []  # byte ranges of the IFDs read so far
    entries_left = len(data) // 12  # every entry read is a distinct 12 bytes of the file
    best: tuple[int, int] | None = None
    while queue:
        offset = queue.pop()
        if not offset:
            continue
        if len(spans) >= _MAX_TIFF_IFDS:
            raise _UnreadableError
        count = _u(data, offset, e + "H")
        end = offset + 2 + 12 * count + 4
        # IFDs that share bytes would let one entry table be read again and again.
        if any(lo < end and offset < hi for lo, hi in spans):
            raise _UnreadableError
        spans.append((offset, end))
        entries_left -= count
        if entries_left < 0:
            raise _UnreadableError
        size: dict[int, int] = {}
        for i in range(count):
            entry = offset + 2 + 12 * i
            tag, kind = _u(data, entry, e + "H"), _u(data, entry + 2, e + "H")
            if tag in _TIFF_SIZE_TAGS:
                if tag in size or _u(data, entry + 4, e + "I") != 1 or kind not in (3, 4):
                    raise _UnreadableError  # repeated, or not one SHORT or LONG
                size[tag] = _u(data, entry + 8, e + ("H" if kind == 3 else "I"))
            elif tag == _TIFF_SUBIFDS:
                # SubIFDs (DNG previews, reduced images) are images too, read the same way.
                n = _u(data, entry + 4, e + "I")
                if kind not in (4, 13) or n == 0:
                    raise _UnreadableError
                entries_left -= n  # each offset read is 4 distinct bytes, charged as an entry
                if entries_left < 0:
                    raise _UnreadableError
                at = entry + 8 if n == 1 else _u(data, entry + 8, e + "I")
                queue.extend(_u(data, at + 4 * k, e + "I") for k in range(n))
        if 256 not in size or 257 not in size or (322 in size) != (323 in size):
            raise _UnreadableError
        # A decoder allocates a whole tile at once, so a tile larger than the image counts.
        page = (max(size[256], size.get(322, 0)), max(size[257], size.get(323, 0)))
        if best is None or page[0] * page[1] > best[0] * best[1]:
            best = page
        queue.append(_u(data, end - 4, e + "I"))
    if best is None:
        raise _UnreadableError
    return best


_READERS = {
    ".png": _png,
    ".gif": _gif,
    ".jpg": _jpeg,
    ".jpeg": _jpeg,
    ".bmp": _bmp,
    ".webp": _webp,
    ".tif": _tiff,
    ".tiff": _tiff,
}


def image_size(ext: str, data: bytes) -> tuple[int, int] | None:
    """(width, height) from the header for a supported image extension (ASCII-lowercased,
    with its dot), or ``None`` if the header is unreadable or the extension is not one of them."""
    reader = _READERS.get(ext)
    if reader is None:
        return None
    try:
        w, h = reader(data)
    except _UnreadableError:
        return None
    return (w, h) if w > 0 and h > 0 else None
