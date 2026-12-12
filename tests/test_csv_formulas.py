"""Opt-in: CSV cells that a spreadsheet would run as formulas fail (OWASP CSV Injection)."""

from __future__ import annotations

import time

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy

ON = UploadSentinel(allowed_extensions=[".csv", ".tsv", ".txt"], block_csv_formulas=True)
OFF = UploadSentinel(allowed_extensions=[".csv", ".tsv", ".txt"])


def _csv(result):
    return [f for f in result.findings if f.check == "csv_formula"]


def _fails(data: bytes, name: str = "a.csv") -> bool:
    result = ON.validate_bytes(data, name)
    f = _csv(result)
    return not result.passed and len(f) == 1 and not f[0].passed and f[0].severity.value == "high"


def test_off_by_default():
    assert OFF.validate_bytes(b"=cmd|' /C calc'!A0\n", "a.csv").passed


@pytest.mark.parametrize(
    "data",
    [
        b"name,total\n=cmd|' /C calc'!A0,1\n",
        b"a,+cmd|' /C calc'!A0\n",
        b"a,-2+3+cmd|' /C calc'!A0\n",
        b"a,@SUM(1+1)*cmd|' /C calc'!A0\n",
        b'a,"=HYPERLINK(""http://evil.example"",""click"")"\n',  # quoted cell
        b"a,  =1+1\n",  # leading spaces
        b"a;=cmd|' /C calc'!A0\n",  # semicolon, as Excel splits in many locales
        b"a,b\r=1+1,c\r\n",  # a bare CR starts a cell
        "a,＝1+1\n".encode(),  # full-width equals
        "a,＠SUM(A1)\n".encode(),
        b"\xef\xbb\xbfa,=1+1\n",  # UTF-8 byte order mark
        "a,=1+1\n".encode("utf-16"),  # UTF-16 with byte order mark
        b"=1+1",  # first cell, no newline
        b"a,\x00=1+1\n",  # NUL, listed by ASVS 1.2.10
        b'a,""=1+1\n',  # doubled quote before the formula
        b'a,"""=1+1"""\n',  # several quotes
        b'a," "=1+1\n',  # quotes and spaces mixed
        b"a,\x0b=1+1\n",  # vertical tab
        b"a,\x0c=1+1\n",  # form feed
        "a,-\u0661\u0662\n".encode(),  # non-ASCII digits are not a plain number
        "a,-1\u00a0\n".encode(),  # non-ASCII white space after a number
    ],
)
def test_formula_cells_fail(data):
    assert _fails(data)


@pytest.mark.parametrize(
    "data",
    [
        b"sep=~\nname~value\na~=1+1\n",
        b"sep=|\r\nname|value\r\na|@SUM(A1)\r\n",
        b'"sep=~"\nname~value\na~=1+1\n',  # quoted directive
        b"SEP=~\na~=1+1\n",
        b"\xef\xbb\xbfsep=~\na~=1+1\n",  # after a byte order mark
    ],
)
def test_sep_line_adds_a_separator(data):
    assert _fails(data)


@pytest.mark.parametrize(
    "data",
    [
        b"sep=\na,b\n",  # no separator named
        b"sep=~~\na~b\n",  # more than one character
        b"sep==\na=b\n",  # a formula character as the separator
        b"sep=-\na-b\n",
        b'sep="\na"b\n',
    ],
)
def test_unusable_sep_line_fails(data):
    assert _fails(data)


def test_sep_line_with_ordinary_data_passes():
    result = ON.validate_bytes(b"sep=~\nname~amount\nrent~-1200\n", "a.csv")
    assert result.passed and [f.passed for f in _csv(result)] == [True]


def test_tsv_is_checked():
    assert _fails(b"a\t=1+1\n", "a.tsv")


@pytest.mark.parametrize(
    "data",
    [
        b"name,amount\nrent,-1200\nrefund,+35.50\nrate,-1.5e3\n",
        b"name,note\nbob,-\nann,+\n",  # a lone sign is not a formula
        b"name,email\nbob,bob@example.com\n",  # @ not at the start
        b"a,b\r\nc,d\r\n",  # CRLF line endings
        b'a,"-12" ,"""quoted"""\n',  # quoted number, quoted text
        b"name\nsep=~\n",  # sep= only counts on the first line
        b"",
    ],
)
def test_ordinary_data_passes(data):
    result = ON.validate_bytes(data or b"x", "a.csv")
    assert result.passed and [f.passed for f in _csv(result)] == [True]


def test_only_csv_and_tsv_are_checked():
    assert ON.validate_bytes(b"=1+1\n", "a.txt").passed
    assert not _csv(ON.validate_bytes(b"=1+1\n", "a.txt"))


def test_message_names_the_cell_but_not_its_payload():
    f = _csv(ON.validate_bytes(b"a,b\nc,=cmd|' /C calc'!A0\n", "a.csv"))[0]
    assert "line 2" in f.message and "calc" not in f.message


def test_policy_option(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("version: '1'\nrules:\n  content:\n    block_csv_formulas: true\n")
    policy = Policy.load(p)
    assert policy.block_csv_formulas is True
    assert policy.to_dict()["rules"]["content"]["block_csv_formulas"] is True
    assert not UploadSentinel.from_policy(policy).validate_bytes(b"=1+1", "a.csv").passed


def test_needs_content_checks():
    with pytest.raises(ValueError, match="block_csv_formulas needs"):
        UploadSentinel(check_content=False, block_csv_formulas=True)


@pytest.mark.parametrize(
    "shape",
    [
        lambda n: b"a," + b'" \x0b\x0c' * n + b"-" + b"1" * n + b'"' * n + b"x\n",
        lambda n: b"a," + b"-" + b"1" * n + b"." + b"1" * n + b"e+" + b"1" * n + b"x\n",
        lambda n: b"sep=~\n" + b"-1~" * n + b"\n",
        lambda n: b"a," + b'""' * n + b"\n",
    ],
)
def test_hostile_cells_take_time_in_proportion(shape):
    def cpu(n: int) -> float:
        data = shape(n)
        start = time.process_time()
        _csv(ON.validate_bytes(data, "a.csv"))
        return time.process_time() - start

    assert cpu(800_000) < 3 * max(cpu(400_000), 0.1)
