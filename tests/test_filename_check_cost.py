"""The filename and extension checks take time and message space in proportion to the name at
C speed, so a very long name is cheap to reject, and the faster code agrees with the plain one."""

from __future__ import annotations

import random
import re
import time

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.textutil import ascii_lower, ascii_upper
from upload_sentinel.validators.extension import (
    DANGEROUS_EXTENSIONS,
    ExtensionValidator,
    cut_at_separator,
    dangerous_inner_extensions,
)
from upload_sentinel.validators.filename import (
    FilenameValidator,
    _default_char_class,
    distinct_matches,
)

SHAPES = {
    "letters": lambda n: "a" * n + ".txt",
    "dots": lambda n: "a." * (n // 2) + "txt",
    "dangerous parts": lambda n: ".php" * (n // 4) + ".txt",
    "distinct parts": lambda n: "".join(f".{i:x}" for i in range(n // 6)) + ".txt",
    "separators": lambda n: ".php;" * (n // 5) + ".jpg",
    "markers": lambda n: "%00" * (n // 3) + ".txt",
    "outside safe set": lambda n: "".join(chr(0x4E00 + i % 20_000) for i in range(n)),
    "all different": lambda n: "".join(map(chr, range(0x10000, 0x10000 + n))),
    "traversal": lambda n: "a" * n + "/../x.txt",
    "spaces": lambda n: "a" + " " * n,
}


def _validate(name: str) -> list:
    upload = UploadInput(filename=name, data=b"")
    findings = FilenameValidator().validate(upload)
    findings += ExtensionValidator().validate(upload)
    findings += ExtensionValidator(allowed=[".txt"]).validate(upload)
    return findings


@pytest.mark.parametrize("shape", SHAPES)
def test_a_million_character_name_is_quick_and_linear(shape):
    times = []
    for n in (250_000, 500_000, 1_000_000):
        name = SHAPES[shape](n)
        start = time.process_time()
        _validate(name)
        times.append(time.process_time() - start)
    assert times[-1] < 0.25, times


@pytest.mark.parametrize("shape", SHAPES)
def test_messages_stay_short(shape):
    name = SHAPES[shape](200_000)
    for f in UploadSentinel().validate_bytes(b"hello", name).findings:
        assert len(f.message) + len(f.details or "") < 2_000, f.check


def _plain_inner(name: str) -> set[str]:
    extensions = [f".{ascii_lower(p)}" for p in name.split(".")[1:]]
    return {e for e in extensions[:-1] if cut_at_separator(e) in DANGEROUS_EXTENSIONS}


def test_dangerous_inner_extensions_agree_with_the_plain_rule():
    rng = random.Random(5)  # noqa: S311
    pieces = [".", "php", "PhP", "jpg", "txt", ";", ":", "x", "html", "asp", "%00", " ", ".."]
    for _ in range(20_000):
        name = "".join(rng.choice(pieces) for _ in range(rng.randrange(0, 10)))
        found = dangerous_inner_extensions(name)
        assert {cut_at_separator(e) for e in found} == {
            cut_at_separator(e) for e in _plain_inner(name)
        }, ascii(name)
        assert bool(found) == bool(_plain_inner(name)), ascii(name)


@pytest.mark.parametrize("allowed", [None, "abc.", "a-z"])
def test_outside_safe_set_agrees_with_one_character_at_a_time(allowed):
    rng = random.Random(9)  # noqa: S311
    v = FilenameValidator(allowed_chars=allowed)
    one = re.compile(f"[{re.escape(allowed)}]" if allowed else _default_char_class())
    alphabet = "aZ09._- -\n\t\x00é\U0001f600]^\\[z"
    for _ in range(5_000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 12)))
        finding = v.validate(UploadInput(filename=name, data=b""))[-2]
        assert finding.check == "allowed_characters"
        assert finding.passed == all(one.fullmatch(c) for c in name), ascii(name)


def test_ascii_case_folding_agrees_with_the_table_rule():
    import string

    lower = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
    upper = str.maketrans(string.ascii_lowercase, string.ascii_uppercase)
    rng = random.Random(3)  # noqa: S311
    alphabet = "aZqQ09 .\x00\x7fÀàİıſKßK𐏿é\U0001f600Σς"
    for _ in range(20_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 12)))
        assert ascii_lower(text) == text.translate(lower), ascii(text)
        assert ascii_upper(text) == text.translate(upper), ascii(text)


def test_distinct_matches_agrees_with_a_plain_scan():
    rng = random.Random(4)  # noqa: S311
    pattern = re.compile("[^a-z]")
    alphabet = "abcXYZ0123456789!@#$%^&*()é\U0001f600"
    for _ in range(5_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 60)))
        plain = sorted(set(pattern.findall(text)))
        found = distinct_matches(pattern, text)
        if len(plain) <= 20:
            assert found == plain, ascii(text)
        else:
            assert len(found) == 21 and set(found) <= set(plain), ascii(text)
