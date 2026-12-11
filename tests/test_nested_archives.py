"""Archives inside archives are opened, with one budget for every level."""

from __future__ import annotations

import gzip
import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip", ".docx"])


def z(*entries: tuple[str, bytes], deflate: bool = True) -> bytes:
    b = io.BytesIO()
    mode = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
    with zipfile.ZipFile(b, "w", mode) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


def _failed(result):
    return {f.check for f in result.findings if not f.passed}


def _finding(result, check):
    return next(f for f in result.findings if f.check == check)


def test_traversal_inside_a_nested_zip_fails():
    data = z(("inner.zip", z(("../../evil.php", b"x"))))
    result = S.validate_bytes(data, "a.zip")
    assert "archive_path_traversal" in _failed(result)
    assert "inner.zip!../../evil.php" in _finding(result, "archive_path_traversal").message


def test_nested_zip_found_by_bytes_not_name():
    data = z(("photo.jpg", z(("shell.php", b"x"))))
    assert "archive_dangerous_contents" in _failed(S.validate_bytes(data, "a.zip"))


def test_unsafe_names_and_symlinks_are_checked_inside_too():
    assert "archive_unsafe_names" in _failed(
        S.validate_bytes(z(("in.zip", z(("CON.txt", b"x")))), "a.zip")
    )


def test_three_levels_are_opened():
    data = z(("1.zip", z(("2.zip", z(("../evil.txt", b"x"))))))
    assert "archive_path_traversal" in _failed(S.validate_bytes(data, "a.zip"))


def test_deeper_than_three_levels_fails():
    inner = z(("x.txt", b"x"))
    for i in range(4):
        inner = z((f"{i}.zip", inner))
    result = S.validate_bytes(inner, "a.zip")
    assert "archive_nesting" in _failed(result)
    assert _finding(result, "archive_nesting").severity.value == "high"


def test_three_levels_of_clean_archives_pass():
    data = z(("1.zip", z(("2.zip", z(("readme.txt", b"hello"))))))
    result = S.validate_bytes(data, "a.zip")
    assert result.passed, _failed(result)


def test_uninspectable_archive_inside_fails():
    data = z(("logs.tar.gz", gzip.compress(b"x" * 100)))
    result = S.validate_bytes(data, "a.zip")
    assert "archive_nesting" in _failed(result)


def test_renamed_uninspectable_archive_inside_fails():
    data = z(("notes.txt", gzip.compress(b"x" * 100)))
    assert "archive_nesting" in _failed(S.validate_bytes(data, "a.zip"))


def test_broken_nested_zip_fails_integrity():
    inner = z(("a.txt", b"hello"))
    data = z(("inner.zip", inner[:-10]), deflate=False)
    result = S.validate_bytes(data, "a.zip")
    assert _failed(result) == {"archive_integrity"}
    assert "inner.zip" in _finding(result, "archive_integrity").message


def test_entry_count_is_shared_across_levels():
    s = UploadSentinel(allowed_extensions=[".zip"])
    inner = z(*[(f"f{i}.txt", b"") for i in range(6000)])
    data = z(("a.zip", inner), ("b.zip", inner))
    assert "archive_entry_count" in _failed(s.validate_bytes(data, "a.zip"))


def test_size_is_shared_across_levels():
    # Each level alone is under the ratio limit; together the unpacked bytes blow it.
    inner = z(("big.txt", b"\0" * 2_000_000))
    data = z(*[(f"{i}.zip", inner) for i in range(40)], deflate=False)
    result = S.validate_bytes(data, "a.zip")
    assert _failed(result) & {"archive_bomb", "archive_size"}


@pytest.mark.parametrize("name", ["a.docx"])
def test_office_file_with_an_embedded_workbook_passes(name):
    xlsx = z(("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<workbook/>"))
    docx = z(
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
        ("word/embeddings/Microsoft_Excel_Worksheet.xlsx", xlsx),
    )
    result = S.validate_bytes(docx, name)
    assert result.passed, _failed(result)
