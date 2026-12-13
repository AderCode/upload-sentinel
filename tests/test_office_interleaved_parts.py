"""Opt-in block_active_content: an Office package with a part stored in pieces fails.

OPC lets a part be split across ZIP entries named ``part/[0].piece`` ... ``part/[n].last.piece``
(interleaving). The checks read whole entries, so a package with pieces cannot be judged.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".docx", ".zip"], block_active_content=True)
TYPES = (
    b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    b'<Default Extension="xml" ContentType="application/xml"/></Types>'
)
DOC = b"<document/>"


def package(files: list[tuple[str, bytes]]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, body in files:
            z.writestr(n, body)
    return out.getvalue()


def active(data: bytes, name: str = "a.docx") -> bool | None:
    found = [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]
    return None if not found else not found[0].passed


@pytest.mark.parametrize(
    "files",
    [
        [("[Content_Types].xml", TYPES), ("word/document.xml/[0].piece", DOC[:5]),
         ("word/document.xml/[1].last.piece", DOC[5:])],
        [("[Content_Types].xml", TYPES), ("word/vbaProject.bin/[0].last.piece", b"x")],
        [("[Content_Types].xml", TYPES), ("word/document.xml/[12].PIECE", DOC)],
        [("[Content_Types].xml/[0].piece", TYPES[:40]),
         ("[Content_Types].xml/[1].last.piece", TYPES[40:]), ("word/document.xml", DOC)],
        [("[Content_Types].xml/[0].last.piece", TYPES), ("word/document.xml", DOC)],
    ],
)  # fmt: skip
@pytest.mark.parametrize("name", ["a.docx", "a.zip"])
def test_part_in_pieces_fails(files, name):
    assert active(package(files), name) is True


@pytest.mark.parametrize(
    "piece",
    ["word/[0].piece.xml", "word/[x].piece", "word/0.piece", "word/[0].pieces", "word/[0]piece"],
)
def test_names_that_are_not_pieces_are_judged_as_usual(piece):
    files = [("[Content_Types].xml", TYPES), ("word/document.xml", DOC), (piece, b"<a/>")]
    assert active(package(files)) is False
