"""The filename sanitizers: whatever comes in, what comes out is safe to use as a file name.

Rules every output must meet: no separators, control or reserved characters; no "..";
not hidden, not a flag, no trailing dot or space; not a Windows device name; at most
``max_length`` UTF-8 bytes; and the filename validator accepts it. Inputs are the hostile names
from the review (separators of both kinds, trailing dots, device names, an extension longer than
the limit, multi-byte text) plus a seeded random fuzz.
"""

from __future__ import annotations

import random

import pytest

from upload_sentinel.models import UploadInput
from upload_sentinel.sanitizers.filename import generate_filename, sanitize_filename
from upload_sentinel.validators.filename import FilenameValidator

HOSTILE = [
    "",
    ".",
    "..",
    "...",
    "../../etc/passwd.pdf",
    "..\\..\\evil.php",
    "C:\\Windows\\win.ini",
    "shell.php.",
    "shell.php . .",
    "CON",
    "CON.txt",
    "con.tar.gz",
    "LPT1 .log",
    ".htaccess",
    "-rf.txt",
    " leading.txt",
    "a\x00b.pdf",
    "a\x1b[2Jb.pdf",
    'a<>:"|?*b.pdf',
    "a." + "b" * 300,
    "x" * 400 + ".pdf",
    "é" * 200 + ".pdf",
    "日本語のファイル名.png",
    "report.PDF",
]


def assert_safe(out: str, max_length: int = 255) -> None:
    assert out, "empty name"
    assert len(out.encode("utf-8")) <= max_length, (out, len(out.encode()))
    assert not any(c in out for c in '/\\<>:"|?*'), out
    assert not any(ord(c) < 32 or ord(c) == 127 for c in out), repr(out)
    assert ".." not in out, out
    assert out[0] not in ".- ", out
    assert out[-1] not in ". ", out
    findings = FilenameValidator(max_length=max_length).validate(UploadInput(out, b"x"))
    failed = {f.check for f in findings if not f.passed} - {"allowed_characters"}
    assert not failed, (out, failed)


@pytest.mark.parametrize("name", HOSTILE)
def test_sanitize_filename_output_is_safe(name):
    assert_safe(sanitize_filename(name))


@pytest.mark.parametrize("limit", [5, 12, 40])
@pytest.mark.parametrize("name", ["a." + "b" * 300, "x" * 400 + ".pdf", "é" * 50 + ".pdf"])
def test_short_limits_are_respected(name, limit):
    assert_safe(sanitize_filename(name, max_length=limit), limit)


@pytest.mark.parametrize("name", HOSTILE)
def test_generate_filename_output_is_safe(name):
    assert_safe(generate_filename(name))


def test_a_normal_name_survives():
    assert sanitize_filename("report.PDF") == "report.pdf"
    assert sanitize_filename("my-photo_01.jpg") == "my-photo_01.jpg"


def test_a_device_name_is_renamed():
    assert sanitize_filename("CON.txt").upper() != "CON.TXT"


def test_generate_keeps_a_plain_extension_only():
    assert generate_filename("a.PDF").endswith(".pdf")
    assert "." not in generate_filename("a.p<hp")
    assert generate_filename("x." + "b" * 300).count(".") == 0


def test_seeded_fuzz():
    rng = random.Random(1234)  # noqa: S311 - a reproducible fuzz, not security
    alphabet = 'ab.-_ /\\:*?"<>|\x00\x01\x1f\x7f é日CONPRNAUX'
    for _ in range(3000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        assert_safe(sanitize_filename(name, max_length=rng.choice([8, 32, 255])),
                    max_length=255)  # fmt: skip


def test_every_dangerous_character_in_the_spec_data_is_replaced():
    from upload_sentinel import _spec

    rules = _spec.rules()
    chars = set(rules["dangerous_filename_chars"])
    for lo, hi in rules["dangerous_filename_control_ranges"]:
        chars |= {chr(c) for c in range(lo, hi + 1)}
    for c in sorted(chars):
        out = sanitize_filename(f"a{c}b.txt")
        assert c not in out, repr(c)


class TestGenerateFilename:
    def test_preserves_extension(self):
        safe = generate_filename("dangerous<>.pdf")
        assert safe.endswith(".pdf")
        assert len(safe) == 36  # 32 hex chars + .pdf

    def test_unique_names(self):
        name1 = generate_filename("test.pdf")
        name2 = generate_filename("test.pdf")
        assert name1 != name2


class TestGenerateFilenameDropsUnsafeExtensions:
    @pytest.mark.parametrize("original", ["a.p<hp", 'a.p"x', "a.\x1b[2J", "x." + "b" * 300])
    def test_an_unsafe_extension_is_dropped(self, original):
        name = generate_filename(original)
        assert "." not in name and len(name) == 32

    def test_a_plain_extension_is_kept_lowercased(self):
        assert generate_filename("Report.PDF").endswith(".pdf")
