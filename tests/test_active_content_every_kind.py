"""block_active_content judges a file as every kind of document it can be read as: a file that
is two kinds at once (a ZIP named .rtf, a DOCX that is also a PDF) fails, since each reader
would open it as the kind it expects."""

from __future__ import annotations

import io
import zipfile

import pytest

from tests.pdfbuild import build_pdf
from upload_sentinel import UploadSentinel

pytest.importorskip("pikepdf")
ON = UploadSentinel(
    allowed_extensions=[".zip", ".docx", ".rtf", ".pdf", ".dat"], block_active_content=True
)
TYPES = b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'


def _zip(*entries: tuple[str, bytes], comment: bytes = b"") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
        for name, body in entries:
            z.writestr(name, body)
        z.comment = comment
    return out.getvalue()


def _active(data: bytes, name: str):
    return [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]


def test_a_zip_package_named_rtf_fails():
    docx = _zip(("[Content_Types].xml", TYPES), ("word/document.xml", b"<w/>"))
    found = _active(docx, "report.rtf")
    assert len(found) == 1 and not found[0].passed and "more than one kind" in found[0].message


def test_a_package_that_is_also_a_pdf_fails():
    pdf = build_pdf()
    tail = pdf[pdf.rindex(b"startxref") :]
    data = _zip(("a.pdf", pdf), ("[Content_Types].xml", TYPES), comment=tail)
    found = _active(data, "report.docx")
    assert len(found) == 1 and not found[0].passed and "more than one kind" in found[0].message


def test_a_zip_of_stored_pdfs_is_judged_as_a_zip():
    # The PDF header is near the start, and a PDF's startxref near the end, but its offset
    # does not lead a reader to cross-reference data: the file is not a PDF.
    data = _zip(("a.pdf", build_pdf()), ("b.pdf", build_pdf(b"<</A (" + b"x" * 500 + b")>>")))
    assert ON.validate_bytes(data, "papers.zip").passed


def _kinds_cpu(data: bytes) -> float:
    import time

    from upload_sentinel.validators.content import _document_kinds

    start = time.process_time()
    for _ in range(50):
        _document_kinds(data, ".zip")
    return time.process_time() - start


def test_telling_kinds_apart_does_not_grow_with_the_file():
    # The PDF header first, then a ZIP end record, with startxref and white space everywhere.
    def shape(n: int) -> bytes:
        body = b"%PDF-1.7\n" + (b"startxref " + b" " * 60) * (n // 70)
        return body + b"startxref 9" + b"PK\x05\x06" + b"\0" * 18

    small, large = shape(1_000_000), shape(2_000_000)
    assert _kinds_cpu(large) < 3 * max(_kinds_cpu(small), 0.1)


@pytest.mark.parametrize("width", [1, 13, 30])
def test_the_startxref_offset_is_read_whole_however_it_is_padded(width):
    pdf = build_pdf()
    at = pdf.rindex(b"startxref")
    offset = int(pdf[at + 9 :].split()[0])
    tail = b"startxref\n" + b"%0*d" % (width, offset) + b"\n%%EOF\n"
    data = _zip(("a.pdf", pdf), ("[Content_Types].xml", TYPES), comment=tail)
    found = _active(data, "report.docx")
    assert len(found) == 1 and not found[0].passed and "more than one kind" in found[0].message
