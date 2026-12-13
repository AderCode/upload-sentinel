"""Hostile inputs for fail-closed branches in the PDF scan, the flat OpenDocument parser and
the image header readers that the rest of the suite never reached.

Each guard turns a malformed or abusive input into a failure, and each test names the reason,
so a change that let the input through another way, or not at all, is caught.
"""

from __future__ import annotations

import struct

import pytest

from tests.pdfbuild import build_pdf
from upload_sentinel import UploadSentinel
from upload_sentinel.validators.active_content import flat_odf_active_content
from upload_sentinel.validators.image_header import image_size

pytest.importorskip("pikepdf")

ACTIVE = UploadSentinel(
    allowed_extensions=[".pdf", ".fodt", ".xml"],
    block_active_content=True,
    check_magic_bytes=False,
)


def _active_reason(data: bytes, name: str) -> str:
    result = ACTIVE.validate_bytes(data, name)
    found = [f for f in result.findings if f.check == "active_content"]
    assert len(found) == 1 and not found[0].passed and not result.passed, found
    return found[0].message


# ---- PDF scan ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("obj", "reason"),
    [
        (b"[" * 501 + b"]" * 501, "nests values more than 500 deep"),
        (b"<< /A 1 ]", "unbalanced brackets"),
        (b"<< /A 1 ) >>", "stray delimiter"),
    ],
)
def test_pdf_values_the_scan_cannot_follow_fail(obj, reason):
    assert reason in _active_reason(build_pdf(obj), "a.pdf")


@pytest.mark.parametrize(
    "obj",
    [
        b"<< /Type /XRef /Size 100001 >>",
        b"<< /Type /XRef /Index [1 2 3] >>",
    ],
)
def test_pdf_cross_reference_counts_over_the_limit_or_unpaired_fail(obj):
    assert "more than 100,000 objects" in _active_reason(build_pdf(obj), "a.pdf")


# ---- flat OpenDocument ---------------------------------------------------------------

_DOC = b'<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0">'


@pytest.mark.parametrize(
    "data",
    [
        b"<?xml version='1.0'?><!DOCTYPE d [<!ENTITY e 'x'>]>" + _DOC + b"</office:document>",
        _DOC + b"<office:body>",  # never closed
        _DOC + b"<a></b></office:document>",
    ],
)
@pytest.mark.parametrize("name", ["a.fodt", "a.xml"])
def test_flat_odf_that_is_not_plain_well_formed_xml_fails(data, name):
    assert "cannot be read as XML" in _active_reason(data, name)


def test_flat_odf_with_too_many_elements_fails():
    data = _DOC + b"<a/>" * 500_001 + b"</office:document>"
    assert flat_odf_active_content(data, ".fodt") == (
        True,
        "it has more than 500,000 XML elements",
    )


# ---- image headers -------------------------------------------------------------------

_SOF = b"\xff\xc0\x00\x11\x08\x00\x01\x00\x01\x03" + b"\x01\x11\x00" * 3
_JPEG_TO_SCAN = b"\xff\xd8" + _SOF + b"\xff\xda\x00\x02"


@pytest.mark.parametrize(
    "after_scan",
    [
        b"\xff\xe1\x00\x01",  # a segment after the scan whose length cannot hold itself
        b"\xff\xfe\x00\x02" * 10_001,  # more segments than the reader follows
    ],
)
def test_jpeg_segments_after_the_scan_that_cannot_be_followed_are_unreadable(after_scan):
    assert image_size(".jpg", _JPEG_TO_SCAN + after_scan) is None
    assert image_size(".jpg", _JPEG_TO_SCAN + b"\xff\xd9") == (1, 1)  # control


def _webp_vp8x(*chunks: bytes) -> bytes:
    vp8x = b"VP8X" + struct.pack("<I", 10) + b"\x02\0\0\0" + b"\0\0\0" + b"\0\0\0"  # 1 x 1
    body = b"WEBP" + vp8x + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _anmf(inner: bytes = b"") -> bytes:
    payload = b"\0" * 6 + b"\0\0\0" + b"\0\0\0" + b"\0" * 4 + inner  # a 1 x 1 frame
    return b"ANMF" + struct.pack("<I", len(payload)) + payload


def test_webp_chunks_that_overrun_or_nest_frames_are_unreadable():
    assert image_size(".webp", _webp_vp8x(_anmf())) == (1, 1)  # control
    assert image_size(".webp", _webp_vp8x(b"ICCP" + struct.pack("<I", 1000) + b"x")) is None
    assert image_size(".webp", _webp_vp8x(_anmf(_anmf()))) is None


def _tiff(*ifds: bytes) -> bytes:
    """Little-endian TIFF whose IFDs follow the 8-byte header one after another; each IFD's
    next-IFD offset is filled in to chain them."""
    out = bytearray(b"II*\0" + struct.pack("<I", 8))
    for i, ifd in enumerate(ifds):
        start = len(out)
        nxt = start + len(ifd) + 4 if i + 1 < len(ifds) else 0
        out += ifd + struct.pack("<I", nxt)
    return bytes(out)


def _ifd(*entries: tuple[int, int, int, int]) -> bytes:
    return struct.pack("<H", len(entries)) + b"".join(
        struct.pack("<HHII", tag, kind, count, value) for tag, kind, count, value in entries
    )


_PAGE = ((256, 3, 1, 1), (257, 3, 1, 1))


def test_tiff_with_more_pages_than_the_reader_follows_is_unreadable():
    assert image_size(".tif", _tiff(*[_ifd(*_PAGE)] * 1000)) == (1, 1)  # control
    assert image_size(".tif", _tiff(*[_ifd(*_PAGE)] * 1001)) is None


@pytest.mark.parametrize(
    "subifds",
    [
        (330, 3, 1, 0),  # SubIFDs given as SHORT values
        (330, 4, 0, 0),  # SubIFDs listing none
        (330, 4, 1_000_000, 8),  # more SubIFD offsets than the file has bytes for
    ],
)
def test_tiff_subifds_that_cannot_be_read_are_unreadable(subifds):
    assert image_size(".tif", _tiff(_ifd(*_PAGE))) == (1, 1)  # control
    assert image_size(".tif", _tiff(_ifd(*_PAGE, subifds))) is None
