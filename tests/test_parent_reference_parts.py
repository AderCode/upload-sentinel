"""A path part made only of dots and spaces with at least two dots (``..``, ``...``, ``.. ``,
``. .``) is a reference to the parent folder: Windows drops trailing dots and spaces from a
part, so such a part can resolve to ``..``. It fails path traversal wherever ``..`` does, in an
archive entry's name and in an uploaded file name. A part with one dot (``.``, ``. ``) is not
one."""

from __future__ import annotations

import io
import itertools
import zipfile

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.sanitizers import sanitize_filename
from upload_sentinel.textutil import is_parent_part
from upload_sentinel.validators.filename import FilenameValidator

S = UploadSentinel(allowed_extensions=[".zip"])

PARENT_PARTS = ["..", ".. ", "...", ". .", ".. .", " ..", ". . .", "....", "..  "]
NOT_PARENT_PARTS = [".", ". ", " .", "  .  ", "a..", "..a", ". a .", ""]


def _zip(*entries: tuple[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries:
            z.writestr(zipfile.ZipInfo(name), data)
    return buf.getvalue()


def _failed(data: bytes) -> set[str]:
    return {f.check for f in S.validate_bytes(data, "a.zip").findings if not f.passed}


@pytest.mark.parametrize("part", PARENT_PARTS)
def test_parent_parts_are_recognised(part):
    assert is_parent_part(part)


@pytest.mark.parametrize("part", NOT_PARENT_PARTS)
def test_other_parts_are_not(part):
    assert not is_parent_part(part)


@pytest.mark.parametrize("part", PARENT_PARTS)
@pytest.mark.parametrize("template", ["{p}/evil.txt", "a/{p}/{p}/evil.txt", "a\\{p}\\evil.txt"])
def test_archive_entry_with_a_parent_part_fails(part, template):
    assert "archive_path_traversal" in _failed(_zip((template.format(p=part), b"x")))


@pytest.mark.parametrize("part", PARENT_PARTS)
def test_same_inside_a_nested_zip(part):
    inner = _zip((f"{part}/{part}/evil.txt", b"x"))
    assert "archive_path_traversal" in _failed(_zip(("inner.zip", inner)))


@pytest.mark.parametrize("name", ["./a.txt", "a/./b.txt", "a/. /b.txt", "a/ ./b.txt"])
def test_single_dot_parts_are_not_traversal(name):
    assert "archive_path_traversal" not in _failed(_zip((name, b"x")))


def _traversal(name: str):
    findings = FilenameValidator().validate(UploadInput(filename=name, data=b""))
    return next(f for f in findings if f.check == "path_traversal")


@pytest.mark.parametrize("part", PARENT_PARTS)
@pytest.mark.parametrize("template", ["{p}", "a/{p}", "{p}\\b.txt"])
def test_uploaded_name_that_is_a_parent_part_fails(part, template):
    finding = _traversal(template.format(p=part))
    assert not finding.passed
    assert finding.severity.value == "critical"


@pytest.mark.parametrize("name", [".", ". ", "a. .b", "report. .pdf"])
def test_uploaded_names_with_spaced_dots_inside_are_not_traversal(name):
    assert _traversal(name).passed


def test_sanitizer_never_outputs_a_parent_part():
    for n in range(1, 6):
        for chars in itertools.product(". ", repeat=n):
            name = "".join(chars)
            for extra in ("", "a", ".txt"):
                out = sanitize_filename(name + extra)
                assert not any(is_parent_part(p) for p in out.replace("\\", "/").split("/"))


def test_check_is_linear():
    assert_proportional(is_parent_part, ". " * 400_000, ". " * 800_000)
    small = "a/" + ". /" * 10_000 + "x"  # a ZIP name is at most 65,535 bytes
    large = "a/" + ". /" * 20_000 + "x"
    assert_proportional(lambda n: S.validate_bytes(_zip((n, b"x")), "a.zip"), small, large)
    assert_proportional(_traversal, ". " * 200_000, ". " * 400_000)
