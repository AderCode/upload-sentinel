"""Files inside an archive must match their extension, like uploads (ASVS 5.2.2)."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip", ".docx"])
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108020000009077532"
    "00000000c4944415478da6360f80f0000010100005f62b55f0000000049454e44ae426082"
)
JPG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffc0000b080001000101011100ffd9")


def z(*entries: tuple[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


def _failed(result):
    return {f.check for f in result.findings if not f.passed}


@pytest.mark.parametrize(
    "name,data",
    [
        ("images/logo.png", b"<?php system($_GET['c']); ?>"),
        ("photo.JPG", b"MZ\x90\x00 this is an executable"),
        ("report.pdf", b"<html><script>alert(1)</script></html>"),
        ("img.png", JPG),  # a real image, but not the type its name says
        ("empty.png", b""),
    ],
)
def test_entry_that_is_not_its_type_fails(name, data):
    result = S.validate_bytes(z((name, data)), "a.zip")
    assert "archive_type_mismatch" in _failed(result)
    f = next(f for f in result.findings if f.check == "archive_type_mismatch")
    assert f.severity.value == "high" and name in f.message


def test_entries_of_the_right_type_pass():
    data = z(("a.png", PNG), ("b.jpg", JPG), ("c.pdf", b"%PDF-1.4\n%%EOF\n"), ("d.txt", b"hi"))
    assert S.validate_bytes(data, "a.zip").passed


def test_xml_parts_without_a_declaration_pass():
    # The XML "signature" is an optional declaration; Office parts often leave it out.
    data = z(("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w:document/>"))
    assert S.validate_bytes(data, "a.docx").passed


def test_svg_entry_without_a_declaration_is_not_type_checked():
    # .svg shares the optional XML declaration, so it is exempt like .xml; the
    # dangerous-extension check on the entry still applies.
    result = S.validate_bytes(z(("logo.svg", b"<!-- logo --><svg/>")), "a.zip")
    assert "archive_type_mismatch" not in _failed(result)
    assert "archive_dangerous_contents" in _failed(result)


def test_entries_in_nested_archives_are_checked():
    data = z(("inner.zip", z(("x.png", b"not a png"))))
    result = S.validate_bytes(data, "a.zip")
    assert "archive_type_mismatch" in _failed(result)
    assert "inner.zip!x.png" in next(
        f.message for f in result.findings if f.check == "archive_type_mismatch"
    )


def test_real_docx_with_an_image_passes():
    docx = pytest.importorskip("docx")
    d = docx.Document()
    d.add_paragraph("hi")
    d.add_picture(io.BytesIO(PNG))
    b = io.BytesIO()
    d.save(b)
    assert S.validate_bytes(b.getvalue(), "a.docx").passed


def test_magic_bytes_off_does_not_turn_this_off():
    # It belongs to the content checks, which look inside archives.
    s = UploadSentinel(allowed_extensions=[".zip"], check_magic_bytes=False)
    assert "archive_type_mismatch" in _failed(s.validate_bytes(z(("a.png", b"x")), "a.zip"))
