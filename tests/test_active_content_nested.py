"""block_active_content looks inside: embedded packages and documents inside archives."""

from __future__ import annotations

import io
import zipfile

import pytest

from tests.pdfbuild import build_pdf
from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".docx", ".zip", ".odt"], block_active_content=True)

CT = b'<Types><Default Extension="xml" ContentType="application/xml"/></Types>'
PDF_JS = build_pdf(b"<</S/JavaScript/JS(app.alert(1))>>")
RTF_OBJ = b"{\\rtf1{\\object\\objemb{\\*\\objdata 01}}}"


def z(*entries: tuple[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


def docx(*extra: tuple[str, bytes]) -> bytes:
    return z(("[Content_Types].xml", CT), ("word/document.xml", b"<document/>"), *extra)


def xlsx(*extra: tuple[str, bytes]) -> bytes:
    return z(("[Content_Types].xml", CT), ("xl/workbook.xml", b"<workbook/>"), *extra)


def _active(data: bytes, name: str):
    return [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]


def _fails(data: bytes, name: str) -> bool:
    f = _active(data, name)
    return len(f) == 1 and not f[0].passed and f[0].severity.value == "high"


@pytest.mark.parametrize(
    "inner_name,inner",
    [
        ("word/embeddings/Microsoft_Excel_Worksheet.xlsx", xlsx(("xl/vbaProject.bin", b"x"))),
        ("word/embeddings/report.pdf", PDF_JS),
        ("word/embeddings/note.rtf", RTF_OBJ),
        ("word/embeddings/sheet.bin", bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504)),
    ],
)
def test_active_content_embedded_in_an_office_file_fails(inner_name, inner):
    assert _fails(docx((inner_name, inner)), "a.docx")


def test_embedded_package_renamed_to_hide_it_still_fails():
    inner = xlsx(("xl/vbaProject.bin", b"x"))
    assert _fails(docx(("word/media/image1.png.bin", inner)), "a.docx")


@pytest.mark.parametrize(
    "inner_name,inner",
    [
        ("invoice.docx", docx(("word/vbaProject.bin", b"x"))),
        ("report.pdf", PDF_JS),
        ("folder/deeper.zip", z(("report.pdf", PDF_JS))),
    ],
)
def test_active_documents_inside_an_ordinary_zip_fail(inner_name, inner):
    assert _fails(z((inner_name, inner)), "a.zip")


def test_clean_documents_inside_pass():
    assert [f.passed for f in _active(docx(("word/embeddings/w.xlsx", xlsx())), "a.docx")] == [True]
    clean_zip = z(("a.docx", docx()), ("b.pdf", build_pdf()))
    assert ON.validate_bytes(clean_zip, "a.zip").passed


def test_an_ordinary_zip_without_documents_gets_no_finding():
    assert not _active(z(("Scripts/run.txt", b"x")), "a.zip")


def test_nesting_beyond_the_depth_limit_is_not_read_here():
    # The archive check fails it (archive_nesting); this check does not go past the limit.
    inner = z(("report.pdf", PDF_JS))
    for i in range(4):
        inner = z((f"{i}.zip", inner))
    result = ON.validate_bytes(inner, "a.zip")
    assert not result.passed
    assert "archive_nesting" in {f.check for f in result.findings if not f.passed}
