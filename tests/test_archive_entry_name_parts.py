"""Archive entry names are judged by the name an extractor would write: split on ``/`` and
``\\``, with empty parts and parts made only of dots and spaces dropped (``..`` stays, and
fails path traversal), the last part left is the file name."""

from __future__ import annotations

import io
import random
import zipfile

import pytest

from tests.pdfbuild import build_pdf
from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.textutil import entry_file_name, entry_name_parts

S = UploadSentinel(allowed_extensions=[".zip"])


def _zip(*entries: tuple[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries:
            z.writestr(zipfile.ZipInfo(name), data)
    return buf.getvalue()


def _failed(data: bytes, sentinel: UploadSentinel = S) -> set[str]:
    result = sentinel.validate_bytes(data, "a.zip")
    return {f.check for f in result.findings if not f.passed}


DOT_PARTS = [
    "shell.php/.",
    "a/shell.php/.",
    "shell.php/./",
    "shell.php/./.",
    "./shell.php/.",
    "shell.php\\.",
    "a\\shell.php/.\\",
    "shell.php/.../",
    "shell.php/. /",
    "shell.php//.//",
]


@pytest.mark.parametrize("name", DOT_PARTS)
def test_entry_is_judged_by_its_last_real_part(name):
    assert "archive_dangerous_contents" in _failed(_zip((name, b"<?php echo 1; ?>")))


@pytest.mark.parametrize("name", DOT_PARTS)
def test_same_names_inside_a_nested_zip(name):
    inner = _zip((name, b"<?php echo 1; ?>"))
    assert "archive_dangerous_contents" in _failed(_zip(("inner.zip", inner)))


@pytest.mark.parametrize("name", ["x.png/.", "x.png\\.", "./x.png/./"])
def test_type_is_taken_from_the_last_real_part(name):
    assert "archive_type_mismatch" in _failed(_zip((name, b"<?php echo 1; ?>")))


@pytest.mark.parametrize("name", ["invoice.pdf.exe/.", "report.php.jpg/./"])
def test_double_extension_uses_the_last_real_part(name):
    assert "archive_dangerous_contents" in _failed(_zip((name, b"x")))


@pytest.mark.parametrize("name", [".", "./", "./.", "\\.", "./.../. /"])
def test_entry_with_data_and_no_file_name_fails(name):
    assert "archive_unsafe_names" in _failed(_zip((name, b"data")))


def test_empty_directory_entries_still_pass():
    data = _zip(("docs/", b""), ("photos.png/", b""), ("docs/a.txt", b"hello"))
    assert not _failed(data)


def test_parent_part_still_fails_traversal():
    assert "archive_path_traversal" in _failed(_zip(("a/shell.txt/..", b"x")))


def test_active_content_dispatch_uses_the_last_real_part():
    # Past the header window, only the entry's extension says it is a PDF.
    sentinel = UploadSentinel(allowed_extensions=[".zip"], block_active_content=True)
    pdf = b" " * 2048 + build_pdf(b"<</S/JavaScript/JS(x)>>", catalog=b"/OpenAction 3 0 R")
    assert "active_content" in _failed(_zip(("doc.pdf/.", pdf)), sentinel)


def test_helpers():
    assert entry_name_parts("./a//b/./c.txt/.") == ["a", "b", "c.txt"]
    assert entry_name_parts("a\\..\\b") == ["a", "..", "b"]
    assert entry_name_parts("a/.../. /b") == ["a", "b"]
    assert entry_file_name("shell.php/.") == "shell.php"
    assert entry_file_name("./.") == ""
    assert entry_file_name("dir/") == "dir"


def test_normalising_names_takes_linear_time():
    assert_proportional(entry_name_parts, "a/./" * 200_000, "a/./" * 400_000)
    assert_proportional(entry_file_name, "./" * 200_000 + "x", "./" * 400_000 + "x")
    assert_proportional(entry_file_name, "x" + "/." * 200_000, "x" + "/." * 400_000)
    assert_proportional(entry_file_name, "./.../" * 100_000, "./.../" * 200_000)


def test_file_name_is_the_last_part_kept():
    rng = random.Random(7)  # noqa: S311
    for _ in range(20_000):
        name = "".join(rng.choice("/\\. ax") for _ in range(rng.randrange(12)))
        parts = entry_name_parts(name)
        assert entry_file_name(name) == (parts[-1] if parts else ""), name
