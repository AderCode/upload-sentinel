"""Opt-in: CSV cells that a spreadsheet would run as formulas fail (OWASP CSV Injection)."""

from __future__ import annotations

import tracemalloc

import pytest

from tests.timing import assert_proportional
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
    small, large = shape(400_000), shape(800_000)
    assert_proportional(lambda data: _csv(ON.validate_bytes(data, "a.csv")), small, large)


@pytest.mark.parametrize("unit", [b"ab\n", b"ab,", b"ab\r\n,"])
def test_many_short_rows_or_cells_use_memory_in_proportion(unit):
    data = unit * 1_000_000
    tracemalloc.start()
    try:
        result = ON.validate_bytes(data, "a.csv")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert _csv(result)[0].passed
    # a few bytes per input byte; a list of every row or cell took about 18 times the input
    assert peak < 4 * len(data) + (4 << 20), peak


def test_rows_and_cells_are_the_same_as_a_plain_split():
    import random
    import re

    from upload_sentinel.validators import csv_formula

    rng = random.Random(1201)  # noqa: S311 - reproducible test data
    alphabet = [
        "a",
        "1",
        "-",
        "=",
        "+",
        "@",
        " ",
        '"',
        "\r",
        "\n",
        "\r\n",
        ",",
        ";",
        "\t",
        "|",
        "~",
    ]
    seps = [csv_formula._LINES, csv_formula._SEPARATORS, re.compile("[,~]")]
    for _ in range(5_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 40)))
        for pattern in seps:
            for size in (1, 2, 3, 7, 1 << 16):
                pieces = list(csv_formula._pieces(pattern, text, size))
                assert pieces == pattern.split(text), (pattern, text, size)
        prefix = "sep=~\n" if rng.random() < 0.3 else ""
        data = (prefix + text).encode()
        expected = _split_formula_cells(csv_formula, data)
        assert csv_formula.formula_cells(data, limit=50) == expected, data


def _split_formula_cells(mod, data):
    """The rule as written before rows and cells were streamed: split into lists."""
    import re

    lines = mod._LINES.split(mod._decode(data))
    extra = mod._sep_directive(lines[0])
    if extra is None:
        return None
    seps = (
        re.compile("[" + re.escape(mod._SEPARATOR_CHARS + extra) + "]")
        if extra
        else mod._SEPARATORS
    )
    found = []
    for line_no, line in enumerate(lines, 1):
        for cell_no, cell in enumerate(seps.split(line), 1):
            cell = cell.lstrip(mod._CELL_START)
            if len(cell) > 1 and cell[0] in mod._PREFIXES and not mod._NUMBER.fullmatch(cell):
                found.append((line_no, cell_no))
                if len(found) >= 50:
                    return found
    return found
