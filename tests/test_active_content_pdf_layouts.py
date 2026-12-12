"""PDFs are judged as a PDF reader (QPDF) reads them, whatever the byte layout.

Each hostile file here once hid JavaScript from a pattern scan; read through the parser, it
either shows the JavaScript or is damaged in a way readers may repair differently, and fails
either way.
"""

from __future__ import annotations

import zlib

import pytest

from tests.pdfbuild import build_pdf
from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".pdf"], block_active_content=True)
JS = b"<</S/JavaScript/JS(app.alert(1))>>"


def _active(data: bytes):
    return next(f for f in ON.validate_bytes(data, "a.pdf").findings if f.check == "active_content")


@pytest.mark.parametrize(
    "filt",
    [
        b" 3 0 R",  # the filter is another object
        b"[3 0 R]",  # an array holding a reference
        b"%comment\n/FlateDecode",  # a comment in the dictionary
        b"/Fl",  # the abbreviation
        b"[/FlateDecode]",
    ],
)
def test_object_stream_filter_however_written(filt):
    data = build_pdf(b"/FlateDecode", packed=(JS,), objstm_filter=filt)
    assert not _active(data).passed


def test_endstream_inside_compressed_data_is_not_the_end():
    # zlib output that happens to contain "endstream": the stream's length decides.
    data = build_pdf(packed=(JS,), encode=lambda raw: zlib.compress(raw) + b"endstream")
    assert not _active(data).passed


@pytest.mark.parametrize("eol", [b"\x0c\n", b" ", b" \n", b"\r"])
def test_unusual_stream_keyword_endings_fail(eol):
    data = build_pdf(packed=(JS,)).replace(b">>stream\n", b">>stream" + eol, 1)
    assert not _active(data).passed


def test_active_dictionary_after_an_unrelated_obj_word_fails():
    data = build_pdf(b"<</Note(obj) /OpenAction<</S/JavaScript/JS(x)>>>>")
    assert not _active(data).passed


def test_ordinary_objects_pass():
    image = b"<</Type/XObject/Subtype/Image/Width 1/Height 1/Length 1>>stream\n\x00\nendstream"
    assert _active(build_pdf(image, packed=(b"<</Type/Font/Subtype/Type1>>",))).passed


def test_a_pdf_without_cross_reference_data_fails_closed():
    assert not _active(b"%PDF-1.7\n1 0 obj\n<</Type/Catalog>>\nendobj\n%%EOF\n").passed


def test_too_many_objects_fails_closed(monkeypatch):
    from upload_sentinel.validators import pdf_active

    monkeypatch.setattr(pdf_active, "MAX_OBJECTS", 10)
    finding = _active(build_pdf(*[b"<<>>"] * 20))
    assert not finding.passed and "objects" in finding.message


def test_qpdf_limits_are_lowered_never_raised():
    from pikepdf import settings

    from upload_sentinel.validators.pdf_active import set_qpdf_limits

    before = settings.set_qpdf_limits(flate_max_memory=0)  # 0 is unlimited
    try:
        set_qpdf_limits(10**8)
        assert settings.get_qpdf_limits()["flate_max_memory"] == 10**8
        settings.set_qpdf_limits(flate_max_memory=1000)
        set_qpdf_limits(10**8)
        assert settings.get_qpdf_limits()["flate_max_memory"] == 1000
    finally:
        settings.set_qpdf_limits(**before)
