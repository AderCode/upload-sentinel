"""Invisible and direction-changing characters in names fail (they disguise the real name)."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.cli import _term
from upload_sentinel.sanitizers import sanitize_filename

S = UploadSentinel(allowed_extensions=[".txt"])

INVISIBLE = [
    "‮",  # RIGHT-TO-LEFT OVERRIDE: "invoice‮gpj.exe" shows as "invoiceexe.jpg"
    "‪",
    "‫",
    "‬",
    "‭",  # other embeddings and overrides
    "⁦",
    "⁧",
    "⁨",
    "⁩",  # isolates
    "‎",
    "‏",
    "؜",  # directional marks
    "​",
    "‌",
    "‍",
    "⁠",
    "﻿",  # zero-width
    "­",  # soft hyphen
    "\u0085",
    "\u009b",  # C1 controls (NEL; 0x9B is a terminal escape introducer)
]


@pytest.mark.parametrize("ch", INVISIBLE)
def test_invisible_character_fails_the_upload(ch):
    result = S.validate_bytes(b"hi", f"invoice{ch}gpj.txt")
    assert not result.passed
    f = next(f for f in result.findings if f.check == "dangerous_characters")
    assert not f.passed and f.severity.value == "high"


@pytest.mark.parametrize("ch", INVISIBLE)
def test_sanitizer_removes_it(ch):
    assert ch not in sanitize_filename(f"invoice{ch}gpj.txt")


@pytest.mark.parametrize("ch", ["‮", "​", "⁦"])
def test_cli_shows_it_escaped(ch):
    assert ch not in _term(f"a{ch}b")


def test_ordinary_non_ascii_names_still_only_get_the_medium_finding():
    result = S.validate_bytes(b"hi", "résumé ü 日本.txt")
    assert result.passed
