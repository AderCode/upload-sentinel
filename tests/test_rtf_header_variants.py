"""Opt-in block_active_content: RTF is recognised by the header Word accepts.

Word reads data as RTF when it starts with ``{\\rt`` (not only ``{\\rtf``), after optional
white space or a UTF-8 BOM. An RTF embedded in an Office package (an altChunk part) is judged
like a top-level ``.rtf``, so an embedded object in it fails.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".docx", ".txt"], block_active_content=True)
TYPES = (
    b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    b'<Default Extension="xml" ContentType="application/xml"/></Types>'
)
OBJECT = b"1{\\object\\objemb{\\*\\objdata 01}}}"


def docx(chunk: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", TYPES)
        z.writestr("word/document.xml", b"<document/>")
        z.writestr("word/afchunk.dat", chunk)
    return out.getvalue()


def active(data: bytes, name: str) -> bool | None:
    found = [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]
    return None if not found else not found[0].passed


@pytest.mark.parametrize(
    "prefix",
    [
        b"{\\rtf",
        b"{\\rt",
        b" {\\rt",
        b"\r\n\t {\\rtf",
        b"\xef\xbb\xbf{\\rtf",
        b"\xef\xbb\xbf \xef\xbb\xbf\n{\\rt",
        b" " * 40_000 + b"{\\rt",
        b" " * 32_772 + b"{\\rt",
    ],
)
def test_rtf_with_object_in_a_package_fails(prefix):
    assert active(docx(prefix + OBJECT), "a.docx") is True


@pytest.mark.parametrize("prefix", [b" {\\rt", b"\xef\xbb\xbf{\\rt"])
def test_rtf_with_object_under_another_name_fails(prefix):
    assert active(prefix + OBJECT, "a.txt") is True


@pytest.mark.parametrize("prefix", [b"x{\\rtf", b"{\\r", b"{ \\rtf", b"\x00{\\rtf"])
def test_other_text_is_not_rtf(prefix):
    assert active(docx(prefix + OBJECT), "a.docx") is False
    assert active(prefix + OBJECT, "a.txt") is None
