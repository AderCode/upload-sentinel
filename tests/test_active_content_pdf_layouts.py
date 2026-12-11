"""Object streams in every layout a PDF reader accepts are read, or the PDF fails closed."""

from __future__ import annotations

import zlib

import pytest

from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".pdf"], block_active_content=True)
INNER = zlib.compress(b"3 0 <</S/JavaScript/JS(app.alert(1))>>")


def pdf(*objects: bytes) -> bytes:
    body = b"".join(b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n" for i, o in enumerate(objects))
    return b"%PDF-1.7\n" + body + b"trailer\n<</Root 1 0 R>>\n%%EOF\n"


def stream(dictionary: bytes, eol: bytes = b"\n", data: bytes = INNER) -> bytes:
    return dictionary + b"\nstream" + eol + data + b"\nendstream"


CATALOG = b"<</Type/Catalog/OpenAction 3 0 R>>"


def failed(data: bytes) -> bool:
    return any(
        f.check == "active_content" and not f.passed
        for f in ON.validate_bytes(data, "a.pdf").findings
    )


@pytest.mark.parametrize("eol", [b"\n", b"\r\n", b"\r", b" \n", b"\t\r\n"])
def test_any_stream_keyword_line_ending(eol):
    assert failed(pdf(CATALOG, stream(b"<</Type/ObjStm/N 1/First 4/Filter/FlateDecode>>", eol)))


def test_an_object_stream_without_its_type_is_still_read():
    assert failed(pdf(CATALOG, stream(b"<</N 1/First 4/Filter/FlateDecode>>")))


@pytest.mark.parametrize("key", [b"/Filter", b"/F", b"/DecodeParms", b"/DP"])
def test_a_stream_whose_filter_is_a_reference_fails_closed(key):
    data = pdf(CATALOG, stream(b"<</Type/ObjStm/N 1/First 4" + key + b" 9 0 R>>"), b"/FlateDecode")
    assert failed(data)


def test_a_filter_reference_on_an_untyped_stream_fails_closed():
    assert failed(pdf(CATALOG, stream(b"<</N 1/First 4/Filter 9 0 R>>"), b"/FlateDecode"))


def test_ordinary_streams_still_pass():
    image = stream(b"<</Type/XObject/Subtype/Image/Width 1/Height 1/Length 9 0 R>>", data=b"\x00")
    fonts = stream(b"<</Filter/FlateDecode/N 3>>", data=zlib.compress(b"icc"))
    assert not failed(pdf(b"<</Type/Catalog>>", image, fonts))
