"""A ZIP entry is judged by its data whatever its name: an entry named like a directory (a
name ending in "/" or "\\") is read like any other, and entry names are the names stored in
the archive on every platform (zipfile on Windows rewrites backslashes in ``filename``)."""

from __future__ import annotations

import io
import zipfile

import pytest

from tests.pdfbuild import build_pdf
from upload_sentinel import UploadSentinel
from upload_sentinel.validators.active_content import name_views


def _zip(*entries: tuple[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(zipfile.ZipInfo(name), data, zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def _failed(data: bytes, **kw) -> set[str]:
    result = UploadSentinel(allowed_extensions=[".zip"], **kw).validate_bytes(data, "a.zip")
    return {f.check for f in result.findings if not f.passed}


@pytest.mark.parametrize("name", ["inner/", "inner\\"])
def test_a_zip_held_by_a_directory_named_entry_is_opened(name):
    inner = _zip(("run.exe", b"MZ"))
    assert "archive_dangerous_contents" in _failed(_zip((name, inner)))


def test_a_document_held_by_a_directory_named_entry_is_judged():
    pdf = build_pdf(b"<</S/JavaScript/JS(x)>>", catalog=b"/OpenAction 3 0 R")
    assert "active_content" in _failed(_zip(("docs/", pdf)), block_active_content=True)


def test_an_empty_directory_entry_passes():
    assert not _failed(_zip(("docs/", b""), ("docs/a.txt", b"hello")))


def test_entry_names_are_the_stored_names_on_every_platform():
    info = zipfile.ZipInfo("a\\b.txt")
    info.filename = "a/b.txt"  # what zipfile on Windows makes of the stored name
    assert [v.filename for v in name_views([info])] == ["a\\b.txt"]
