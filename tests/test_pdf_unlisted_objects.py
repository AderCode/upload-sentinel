"""Every object header in a PDF must be one its cross-reference data lists as in use. QPDF
reads only the listed objects, while other readers may also take in an object whose number is
listed as free or not listed at all, so such a file fails closed."""

from __future__ import annotations

from tests.pdfbuild import build_pdf
from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.validators import pdf_active

ON = UploadSentinel(allowed_extensions=[".pdf"], block_active_content=True, max_file_size=50 << 20)
JS = b"<</S/JavaScript/JS(app.alert(1))>>"


def _active(data: bytes):
    return next(f for f in ON.validate_bytes(data, "a.pdf").findings if f.check == "active_content")


def _free_object() -> bytes:
    """Object 3 is in the file, but the cross-reference stream lists it as free."""
    data = build_pdf(JS, catalog=b"/OpenAction 3 0 R")
    row = b"\x01" + data.index(b"3 0 obj").to_bytes(4, "big") + b"\x00"
    assert data.count(row) == 1
    return data.replace(row, b"\x00" * 6)


def _extra_object(header: bytes) -> bytes:
    """An object after the cross-reference stream that the stream does not list."""
    data = build_pdf(catalog=b"/OpenAction 9 0 R")
    at = data.rindex(b"startxref")
    return data[:at] + header + b"\n" + JS + b"\nendobj\n" + data[at:]


def test_an_object_listed_as_free_fails():
    finding = _active(_free_object())
    assert not finding.passed and "cross-reference" in finding.message


def test_an_object_beyond_the_listed_size_fails():
    finding = _active(_extra_object(b"9 0 obj"))
    assert not finding.passed and "cross-reference" in finding.message


def test_an_object_with_an_unlisted_generation_fails():
    data = build_pdf(b"<<>>")
    at = data.rindex(b"startxref")
    finding = _active(data[:at] + b"3 1 obj\n" + JS + b"\nendobj\n" + data[at:])
    assert not finding.passed and "cross-reference" in finding.message


def test_an_object_with_a_huge_number_fails():
    finding = _active(_extra_object(b"9" * 5000 + b" 0 obj"))
    assert not finding.passed


def test_listed_objects_pass():
    assert _active(build_pdf(b"<<>>", packed=(b"<<>>",))).passed


def test_checking_many_unlisted_objects_is_linear():
    def pdf(n: int) -> bytes:
        return _extra_object(
            b"".join(b"%d 0 obj\nnull\nendobj\n" % (i + 10) for i in range(n)) + b"9 0 obj"
        )

    def run(data: bytes) -> None:
        pdf_active.pdf_active_content(data, 100 << 20)

    assert_proportional(run, pdf(40_000), pdf(80_000))
