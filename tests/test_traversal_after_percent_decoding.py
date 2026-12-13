"""An uploaded file name is also judged after percent-decoding (up to three rounds, hex digits
in either case), since a server or framework may decode it before using it as a path. Any
decoded form with a parent reference part or an absolute, drive or UNC start fails
``path_traversal`` (critical). Archive entry names are not percent-decoded by extractors, so
they are judged as stored."""

from __future__ import annotations

import tracemalloc

import pytest

from tests.timing import assert_proportional
from upload_sentinel.models import UploadInput
from upload_sentinel.sanitizers import sanitize_filename
from upload_sentinel.validators.filename import FilenameValidator


def _traversal(name: str):
    upload = UploadInput(filename=name, data=b"x")
    return next(f for f in FilenameValidator().validate(upload) if f.check == "path_traversal")


DECODED_TRAVERSAL = [
    "%2e %2e%5cx.pdf",
    "%2E%2E%5Cx.pdf",
    ".%2e%5Cx.pdf",
    "%2e.%5cx.pdf",
    "%2e%2e%2e",
    "%2e%20%2e",
    "%252e%252e%252f",
    "%252E%252E%255Cx.pdf",
    "%25252e%25252e%25252fx.pdf",
    "%2fetc%2fpasswd",
    "%5c%5cserver%5cshare",
    "C%3a%5cx.pdf",
    "c%3Ax.pdf",
    "a%2f%2e %2e%2fb.pdf",
    "%2e%2e",
    "%c0%2e%2e%2fx",  # not UTF-8 once decoded
]


@pytest.mark.parametrize("name", DECODED_TRAVERSAL)
def test_traversal_after_decoding_fails(name):
    finding = _traversal(name)
    assert not finding.passed, name
    assert finding.severity.value == "critical"


@pytest.mark.parametrize(
    "name",
    [
        "report%20final.pdf",
        "100%.pdf",
        "a%2eb.pdf",
        "%zz%2.pdf",
        "%2epdf",
    ],
)
def test_harmless_or_too_deep_names_pass(name):
    assert _traversal(name).passed, name


def test_sanitizer_output_never_fails_traversal():
    for name in DECODED_TRAVERSAL + ["%%2e2e%2e", "100%.txt", "%252e%252e"]:
        for replacement in ("_", "", "-"):
            out = sanitize_filename(name, replacement=replacement)
            assert _traversal(out).passed, (name, replacement, out)


def test_check_is_linear():
    assert_proportional(_traversal, "%252e" * 200_000, "%252e" * 400_000)
    assert_proportional(_traversal, "%2e%20" * 150_000, "%2e%20" * 300_000)
    assert_proportional(_traversal, "%25" * 300_000, "%25" * 600_000)


def test_memory_on_a_long_name():
    name = "%252e" * 200_000  # a million characters
    tracemalloc.start()
    _traversal(name)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 20 * len(name)


def test_sanitizer_refuses_a_percent_replacement():
    with pytest.raises(ValueError):
        sanitize_filename("a:b.txt", replacement="%")
