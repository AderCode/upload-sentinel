"""PDF bounds that hold as QPDF reads the file: LZW is refused however its name is spelled,
the values QPDF would parse are counted before it parses them, and every way of embedding a
file counts as one."""

from __future__ import annotations

import pytest

from tests.pdfbuild import build_pdf
from tests.timing import assert_proportional, assert_quick
from upload_sentinel import UploadSentinel
from upload_sentinel.validators import pdf_active

ON = UploadSentinel(allowed_extensions=[".pdf"], block_active_content=True)


def _active(data: bytes):
    return next(f for f in ON.validate_bytes(data, "a.pdf").findings if f.check == "active_content")


@pytest.mark.parametrize("name", [b"/LZW#44ecode", b"/#4cZWDecode", b"/#4C#5A#57"])
def test_lzw_spelled_with_escapes_is_refused(name):
    data = build_pdf(packed=(b"<<>>",), objstm_filter=name, encode=lambda b: b)
    finding = _active(data)
    assert not finding.passed and "LZW" in finding.message


def test_an_object_stream_whose_filter_is_lzw_through_a_reference_is_refused():
    # Object 3 holds the name; the escaped spelling keeps it out of a plain byte search.
    data = build_pdf(b"/LZW#44ecode", packed=(b"<<>>",), objstm_filter=b" 3 0 R", encode=bytes)
    assert "LZW" in _active(data).message


def test_too_many_values_fail_closed_before_qpdf_parses_them(monkeypatch):
    monkeypatch.setattr(pdf_active, "MAX_TOKENS", 1000)
    finding = _active(build_pdf(b"<</X [" + b"0 " * 2000 + b"]>>"))
    assert not finding.passed and "values" in finding.message


def test_values_inside_object_streams_count_too(monkeypatch):
    monkeypatch.setattr(pdf_active, "MAX_TOKENS", 1000)
    finding = _active(build_pdf(packed=(b"[" + b"0 " * 2000 + b"]",)))
    assert not finding.passed and "values" in finding.message


def test_a_huge_array_is_refused_quickly():
    small, large = (build_pdf(b"<</X [" + b"0 " * n + b"]>>") for n in (1_100_000, 2_200_000))
    assert not _active(small).passed and not _active(large).passed
    assert_proportional(_active, small, large)


EF = b"<</Type/Filespec/F(a.txt)/EF<</F 4 0 R>>>>"
FILE = b"<</Length 1>>stream\nx\nendstream"


@pytest.mark.parametrize(
    "objs,catalog",
    [
        ((EF, FILE), b"/AF[3 0 R]"),  # associated file, no /Type /EmbeddedFile anywhere
        (
            (b"<</Type/Annot/Subtype/FileAttachment/FS 4 0 R>>", EF.replace(b"4 0", b"5 0"), FILE),
            b"",
        ),
        ((b"<</S/SubmitForm/F(https://example.invalid/)>>",), b"/OpenAction 3 0 R"),
        ((b"<</S/ImportData/F(x.fdf)>>",), b"/OpenAction 3 0 R"),
    ],
)
def test_embedded_files_and_form_actions_fail(objs, catalog):
    assert not _active(build_pdf(*objs, catalog=catalog)).passed


@pytest.mark.parametrize("action", [b"/URI/URI(https://example.com/)", b"/GoTo/D[2 0 R/Fit]"])
def test_links_and_navigation_pass(action):
    assert _active(build_pdf(b"<</S" + action + b">>", catalog=b"/OpenAction 3 0 R")).passed


def test_qpdf_flate_limit_stops_an_object_stream_bomb():
    # 150 MB of spaces in about 150 KB: qpdf's per-stream limit (100 MB) stops decoding.
    data = build_pdf(packed=(b"<<>>" + b" " * (150 << 20),))
    assert not _active(data).passed
    assert_quick(_active, data, limit=1)  # about 0.1 s


def _xref_bomb(entries: int, size_key: bytes = b"/Size") -> bytes:
    """A PDF whose compressed cross-reference stream declares ``entries`` objects, all of
    them pointing into one object stream: a few kilobytes for millions of entries."""
    import zlib

    body, offsets = bytearray(b"%PDF-1.7\n"), {}
    for num, obj in ((1, b"<</Type/Catalog/Pages 2 0 R>>"), (2, b"<</Type/Pages/Kids[]/Count 0>>")):
        offsets[num] = len(body)
        body += b"%d 0 obj\n%s\nendobj\n" % (num, obj)
    offsets[3] = len(body)
    body += b"3 0 obj\n<</Type/ObjStm/N 1/First 4/Length 8>>stream\n4 0 null\nendstream\nendobj\n"
    xref_at = len(body)

    def row(kind: int, field: int, index: int) -> bytes:
        return bytes([kind]) + field.to_bytes(3, "big") + bytes([index])

    rows = row(0, 0, 255) + b"".join(row(1, offsets[n], 0) for n in (1, 2, 3))
    rows += row(2, 3, 0) * (entries - 5) + row(1, xref_at, 0)
    data = zlib.compress(rows, 9)
    body += (
        b"%d 0 obj\n<</Type/XRef%s %d/W[1 3 1]/Root 1 0 R/Filter/FlateDecode/Length %d>>stream\n"
        % (entries - 1, size_key, entries, len(data))
    )
    return bytes(body) + data + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % xref_at


@pytest.mark.parametrize("key", [b"/Size", b"/Si#7Ae"])
def test_a_declared_object_count_over_the_limit_fails_before_qpdf_reads_it(key):
    data = _xref_bomb(1_000_000, key)
    assert len(data) < 20_000
    finding = _active(data)
    assert not finding.passed and "objects" in finding.message
    assert_quick(_active, data, limit=0.5)  # under 1 ms
