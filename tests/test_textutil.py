"""Tests for the cross-language text helpers (spec/SPEC.md)."""

from __future__ import annotations

import pytest

from upload_sentinel.textutil import ascii_lower, ascii_upper, basename, split_ext, utf8_len


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a.PDF", ("a", ".pdf")),
        ("archive.tar.gz", ("archive.tar", ".gz")),
        (".bashrc", (".bashrc", "")),
        (".hidden.txt", (".hidden", ".txt")),
        ("noext", ("noext", "")),
        ("a.", ("a", "")),
        ("shell.php.", ("shell", ".php")),
        ("shell.php ", ("shell", ".php")),
        ("shell.php. .", ("shell", ".php")),
        ("a .pdf", ("a ", ".pdf")),
        (".", ("", "")),
        ("...", ("", "")),
        (". ", ("", "")),
        ("", ("", "")),
    ],
)
def test_split_ext(name, expected):
    assert split_ext(name) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [("a/b/c.txt", "c.txt"), ("a\\b\\c.txt", "c.txt"), ("a/b\\c", "c"), ("c", "c"), ("a/", "")],
)
def test_basename(name, expected):
    assert basename(name) == expected


def test_ascii_case_folding_is_ascii_only():
    assert ascii_lower("ABC.ÉÀK") == "abc.ÉÀK"  # non-ASCII untouched (incl. Kelvin sign)
    assert ascii_upper("abc.éà") == "ABC.éà"
    assert ascii_lower("I") == "i"  # no Turkish-locale surprises


def test_utf8_len_counts_bytes():
    assert utf8_len("abc") == 3
    assert utf8_len("é") == 2
    assert utf8_len("日本") == 6
    assert utf8_len("\ud800") == 1  # lone surrogate -> one byte, like Java/JS encoders
