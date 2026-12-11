"""ZIP data gets the archive checks whatever its name says."""

from __future__ import annotations

import io
import random
import zipfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(
    allowed_extensions=[".txt", ".csv", ".png", ".bin", ".epub"], sanitize_filename=False
)


def _zip(*entries: tuple[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return b.getvalue()


def _failed(result):
    return {f.check for f in result.findings if not f.passed}


EVIL = _zip(("../../evil.php", b"<?php system($_GET[1]);"))
PNG = bytes.fromhex("89504e470d0a1a0a0000000d494844520000000100000001080200000090775320")


@pytest.mark.parametrize("name", ["notes.txt", "data.csv", "blob.bin"])
def test_renamed_zip_gets_the_archive_checks(name):
    result = S.validate_bytes(EVIL, name)
    assert not result.passed
    assert "archive_path_traversal" in _failed(result)


def test_renamed_zip_with_a_dangerous_entry_fails():
    result = S.validate_bytes(_zip(("shell.php", b"x")), "notes.txt")
    assert "archive_dangerous_contents" in _failed(result)


def test_zip_appended_to_an_image_fails():
    result = S.validate_bytes(PNG + EVIL, "a.png")
    assert not result.passed
    assert "archive_integrity" in _failed(result)


def test_zip_with_junk_after_its_end_record_is_still_found():
    # zipfile, and other readers, still open it.
    data = EVIL + b"trailing junk"
    zipfile.ZipFile(io.BytesIO(data)).namelist()
    result = S.validate_bytes(data, "notes.txt")
    assert not result.passed
    assert _failed(result) & {"archive_integrity", "archive_path_traversal"}


def test_truncated_zip_under_another_name_fails():
    result = S.validate_bytes(EVIL[:40], "notes.txt")
    assert "archive_integrity" in _failed(result)


def test_clean_zip_based_format_still_passes():
    epub = _zip(("mimetype", b"application/epub+zip"), ("OEBPS/content.opf", b"<package/>"))
    result = S.validate_bytes(epub, "book.epub")
    assert result.passed, _failed(result)
    assert any(f.check == "archive_bomb" for f in result.findings)


def test_zip_based_format_with_html_pages_fails_like_any_archive():
    # .xhtml is on the dangerous list, inside a .zip or anything else a ZIP reader opens.
    epub = _zip(("mimetype", b"application/epub+zip"), ("OEBPS/c1.xhtml", b"<p>hi</p>"))
    assert "archive_dangerous_contents" in _failed(S.validate_bytes(epub, "book.epub"))


def test_plain_text_gets_no_archive_findings():
    result = S.validate_bytes(b"name,score\nPK,3\n", "data.csv")
    assert result.passed
    assert not [f for f in result.findings if f.check.startswith("archive")]


def test_random_binary_does_not_trigger_the_archive_checks():
    rng = random.Random(7)  # noqa: S311
    for _ in range(50):
        data = rng.randbytes(70_000)
        result = S.validate_bytes(data, "blob.bin")
        assert not [f for f in result.findings if f.check.startswith("archive")]
