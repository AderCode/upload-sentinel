"""sanitize_filename never makes a dangerous extension: removing "%00" or a character, cutting
to length or dropping an unusual extension can leave one in the name, and the extension checks
see it there. Only the extension kept from the original name stays as it was."""

from __future__ import annotations

import random

import pytest

from upload_sentinel.models import UploadInput
from upload_sentinel.sanitizers import content_disposition, sanitize_filename
from upload_sentinel.textutil import ascii_lower, type_ext
from upload_sentinel.validators.extension import (
    DANGEROUS_EXTENSIONS,
    ExtensionValidator,
    cut_at_separator,
)


def _extension_failures(name: str) -> set[str]:
    upload = UploadInput(filename=name, data=b"")
    return {
        f.check
        for f in ExtensionValidator().validate(upload)
        if not f.passed and f.severity.value in ("high", "critical")
    }


@pytest.mark.parametrize(
    "name,options",
    [
        ("shell.php%00", {}),  # the unusual extension is dropped, ".php" is left
        ("x.php%00.jpg", {}),
        ("payload.php.jpg", {}),
        ("a.php;x", {}),
        ("a.ph<p", {"replacement": ""}),
        ("p.txt.php .gif", {}),  # spaces before a dot are removed
        ("doc." + "x" * 300 + ".php" + "x" * 300, {"max_length": 40}),
        ("ph.html%0", {"max_length": 7}),  # cut to length
        ("a.exe .exe_", {"max_length": 9, "replacement": ""}),
        ("report.php", {"preserve_extension": False}),
        ("web.config.txt", {}),
    ],
)
def test_no_dangerous_extension_is_made(name, options):
    out = sanitize_filename(name, **options)
    assert _extension_failures(out) == set(), ascii(out)


def test_the_kept_extension_stays_and_ordinary_dots_stay():
    assert sanitize_filename("shell.php") == "shell.php"  # the policy decides on ".php"
    assert sanitize_filename("report.v2.final.pdf") == "report.v2.final.pdf"
    assert sanitize_filename("archive.tar.gz") == "archive.tar.gz"
    assert sanitize_filename("payload.php.jpg") == "payload_php.jpg"


def test_content_disposition_names_no_dangerous_inner_extension():
    assert ".php." not in content_disposition("x.php%00.jpg")


def test_random_names_never_gain_a_dangerous_extension():
    rng = random.Random(21)  # noqa: S311
    pieces = [
        *"axp0%;: -_<é",
        ".",
        ".php",
        ".PhP",
        "php",
        "ph",
        ".jpg",
        ".txt",
        ".html",
        ".asp;",
        ".jsp",
        ".exe",
        ".config",
        "%00",
        "%0",
        "CON",
        ".htaccess",
        "‮",
    ]
    for _ in range(40_000):
        name = "".join(rng.choice(pieces) for _ in range(rng.randrange(1, 8)))
        limit = rng.choice([255, rng.randrange(3, 16)])
        replacement = rng.choice(["_", "", "-", "p"])
        keep = rng.random() < 0.8
        out = sanitize_filename(
            name, max_length=limit, replacement=replacement, preserve_extension=keep
        )
        failed = _extension_failures(out)
        kept = type_ext(out)
        # The one dangerous extension allowed is the original's own final one, kept as is.
        own = ascii_lower(name.rstrip(". ")).endswith(kept)
        if failed == {"extension_blocklist"} and keep and own:
            assert cut_at_separator(kept) in DANGEROUS_EXTENSIONS
            continue
        assert failed == set(), (ascii(name), limit, replacement, keep, ascii(out))
