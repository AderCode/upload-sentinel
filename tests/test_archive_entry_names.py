"""Archive entry names get the same name rules as uploaded file names."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip"])


def _zip(*names: str) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n in names:
            z.writestr(n, b"%PDF-1.4\n%%EOF\n" if n.endswith(".pdf") else b"x")
    return b.getvalue()


def _failed(result):
    return {f.check for f in result.findings if not f.passed}


@pytest.mark.parametrize(
    "name",
    [
        "CON.txt",
        "docs/nul.pdf",
        "LPT¹.txt",
        "aux/readme.txt",  # a reserved folder name blocks everything under it
        "a‮fdp.txt",
        "a​b.txt",
        "a\rb.txt",
        "a\x1b[2Jb.txt",
        "a|b.txt",
        "a?b.txt",
        'a"b.txt',
        "a<b>.txt",
        "notes.txt:hidden",  # NTFS alternate data stream
    ],
)
def test_unsafe_entry_name_fails(name):
    result = S.validate_bytes(_zip(name), "a.zip")
    assert not result.passed, name
    assert "archive_unsafe_names" in _failed(result)


@pytest.mark.parametrize(
    "name", ["docs/report.pdf", "console.txt", "COM10.txt", "résumé.txt", "a b/c-d_e.txt"]
)
def test_ordinary_entry_names_pass(name):
    result = S.validate_bytes(_zip(name), "a.zip")
    assert result.passed, (name, _failed(result))
