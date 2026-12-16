"""Build the files the end-to-end test uploads, so no test binaries live in the repository.

Every payload is harmless: the "executable" is a bare MZ header followed by text, the PHP
and script snippets only echo a string, and the archives hold zeros. Run with a directory:

    python3 tests/e2e/fixtures.py OUTDIR
"""

from __future__ import annotations

import io
import struct
import sys
import zipfile
import zlib
from pathlib import Path

# An 8x8 grey baseline JPEG (159 bytes), written once by Pillow; the standard library has no
# JPEG encoder.
_JPEG_HEX = (
    "ffd8ffe000104a46494600010100000100010000ffdb004300100b0c0e0c0a100e0d0e1211101318281a18"
    "1616183123251d283a333d3c3933383740485c4e404457453738506d51575f626768673e4d71797064785c"
    "656763ffc0000b080008000801011100ffc40014000100000000000000000000000000000000ffc4001410"
    "0100000000000000000000000000000000ffda0008010100003f003fffd9"
)
# The boundary of the hand-built multipart bodies (curl cannot leave out a part's type).
BOUNDARY = "e2e-boundary-7d1f"


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)


def png(extra_chunks: list[tuple[bytes, bytes]] | None = None) -> bytes:
    """A valid 2x2 grey PNG, with optional ancillary chunks before the image data."""
    header = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 0, 0, 0, 0))
    extra = b"".join(_png_chunk(k, d) for k, d in extra_chunks or [])
    pixels = _png_chunk(b"IDAT", zlib.compress(b"\x00\x80\x80" * 2))
    return b"\x89PNG\r\n\x1a\n" + header + extra + pixels + _png_chunk(b"IEND", b"")


def pdf() -> bytes:
    """A one-page PDF with a correct cross-reference table."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        xref,
    )
    return bytes(out)


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def multipart(filename: str, data: bytes) -> bytes:
    """A form with one ``file`` part that has no Content-Type header."""
    head = f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"'
    return head.encode() + b"\r\n\r\n" + data + f"\r\n--{BOUNDARY}--\r\n".encode()


def build() -> dict[str, bytes]:
    # Four levels of ZIP: one more than max_archive_depth (3) opens.
    nested = _zip({"a.zip": _zip({"b.zip": _zip({"c.zip": _zip({"note.txt": b"hello"})})})})
    return {
        "clean.png": png(),
        "clean.jpg": bytes.fromhex(_JPEG_HEX),
        "clean.pdf": pdf(),
        "clean.txt": b"Quarterly notes: all systems normal.\n",
        "clean.svg": b'<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"><rect/></svg>',
        "renamed-exe.txt": b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56 + b"echo harmless e2e\n",
        "php-in.png": png([(b"tEXt", b"Comment\x00<?php echo 'e2e'; ?>")]),
        "script.svg": b'<svg xmlns="http://www.w3.org/2000/svg"><script>console.log("e2e")</script></svg>',
        "bomb.zip": _zip({"zeros.bin": b"\x00" * (60 * 1024 * 1024)}),
        "nested.zip": nested,
        "oversized.pdf": pdf() + b"%" + b"0" * (11 * 1024 * 1024) + b"\n",
        "no-type-png.body": multipart("photo.png", png()),
        "empty-name.body": multipart("", png()),
    }


def main(outdir: str) -> None:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (out / name).write_bytes(data)


if __name__ == "__main__":
    main(sys.argv[1])
