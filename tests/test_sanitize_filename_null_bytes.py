"""sanitize_filename never leaves a "%00" behind, however the input nests or hides one, and
what it returns always passes the library's own filename checks."""

from __future__ import annotations

import random

import pytest

from tests.timing import assert_proportional
from upload_sentinel.models import UploadInput
from upload_sentinel.sanitizers import sanitize_filename
from upload_sentinel.validators.extension import ExtensionValidator
from upload_sentinel.validators.filename import FilenameValidator


def _failed_checks(name: str, limit: int = 255) -> list[str]:
    upload = UploadInput(filename=name, data=b"", content_type=None)
    findings = FilenameValidator(max_length=limit).validate(upload)
    findings += ExtensionValidator(check_double_extensions=False).validate(upload)
    # allowed_characters is the optional strict character set, which keeps non-ASCII names;
    # the blocklist result depends on the input's extension, not on the sanitizer.
    skip = {"allowed_characters", "extension_blocklist"}
    return [f.check for f in findings if not f.passed and f.check not in skip]


@pytest.mark.parametrize(
    "name,replacement",
    [
        ("a%0%000.png", "_"),
        ("x%%0000.txt", "_"),
        ("%0%000", "_"),
        ("%0%0%0%00000.txt", "_"),
        ("a%0\x850.png", ""),  # a removed control character joins the pieces
        ("a%0..0.png", ""),  # so does a removed ".."
        ("%0.%00.0", ""),
    ],
)
def test_no_null_byte_marker_survives(name, replacement):
    out = sanitize_filename(name, replacement=replacement)
    assert "%00" not in out, ascii(out)
    assert _failed_checks(out) == [], ascii(out)


def test_random_names_pass_the_filename_checks():
    rng = random.Random(13)  # noqa: S311
    alphabet = [
        *"aC0%. -_/\\:<>",
        "%0",
        "%00",
        "\x00",
        "\x85",
        "‮",
        "..",
        "CON",
        "nul",
        "COM1",
        ".txt",
        ".php",
        "é",
        "\U0001f600",
    ]
    for _ in range(30_000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 12)))
        limit = rng.choice([255, rng.randrange(2, 12)])
        replacement = rng.choice(["_", "-", "", "0"])
        out = sanitize_filename(name, max_length=limit, replacement=replacement)
        assert _failed_checks(out, limit) == [], (ascii(name), limit, replacement, ascii(out))


@pytest.mark.parametrize("piece", ["%0", "%0.", "%0\x85"])
def test_deeply_nested_markers_take_little_time(piece):
    def name(n: int) -> str:
        return piece * n + "0" * n + ".txt"

    for n in (20_000, 40_000, 80_000):
        assert "%00" not in sanitize_filename(name(n), replacement="")
    assert_proportional(lambda s: sanitize_filename(s, replacement=""), name(40_000), name(80_000))
