"""Opt-in detection of spreadsheet formulas in CSV files (``block_csv_formulas``).

A spreadsheet that opens a CSV runs a cell starting with ``=``, ``+``, ``-`` or ``@`` (and a
few others) as a formula, which can fetch data, leak it, or run commands through DDE (OWASP
CSV Injection). This finds such cells. It splits on every separator a spreadsheet might use,
so it may see more cells than one program would; that only makes it stricter. A first line
``sep=X`` makes Excel split on ``X``, so ``X`` is split on too.
"""

from __future__ import annotations

import re

from upload_sentinel import _spec
from upload_sentinel.textutil import ascii_lower

_RULES = _spec.rules()["csv_formulas"]
CSV_EXTENSIONS = frozenset(_RULES["extensions"])
_PREFIXES = frozenset(_RULES["formula_prefixes"])
_LINES = re.compile(r"\r\n|\r|\n")
_SEPARATOR_CHARS = "".join(_RULES["separators"])
_SEPARATORS = re.compile("[" + re.escape(_SEPARATOR_CHARS) + "]")
# Removed from the start of a cell before it is judged: spaces, vertical tabs, form feeds and
# quotes, in any number and order, so a quoted or doubled-quote cell is judged by its value.
_CELL_START = ' "\x0b\x0c'
# A plain number, optionally quoted, is data even with a sign: -1200, +35.50, -1.5e3.
# ASCII digits and white space only.
_NUMBER = re.compile(r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"*[ \x0b\x0c]*')


def _decode(data: bytes) -> str:
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", errors="replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # every byte maps, so ASCII prefixes are still seen


def _sep_directive(first_line: str) -> str | None:
    """The separator a first line ``sep=X`` names ("" if the line is not one), or None if
    it is one but names no usable separator: none, several characters, a quote or a formula
    character (splitting on that would hide formulas)."""
    head = first_line.lstrip(' "')
    if ascii_lower(head[:4]) != "sep=":
        return ""
    rest = head[4:].rstrip(" ")
    if len(rest) == 2 and rest[1] == '"':
        rest = rest[0]
    if len(rest) != 1 or rest == '"':
        return None
    if rest in _SEPARATOR_CHARS:
        return ""
    return None if rest in _PREFIXES else rest


def formula_cells(data: bytes, limit: int = 5) -> list[tuple[int, int]] | None:
    """(line, cell) positions, counted from 1, of up to ``limit`` cells that start with a
    formula character, after leading spaces, vertical tabs, form feeds and quotes. A lone sign
    or a plain number is not a formula. None if the first line is an unusable ``sep=``."""
    found: list[tuple[int, int]] = []
    # Spreadsheets end a row at CR LF, LF or a bare CR.
    lines = _LINES.split(_decode(data))
    extra = _sep_directive(lines[0])
    if extra is None:
        return None
    separators = (
        re.compile("[" + re.escape(_SEPARATOR_CHARS + extra) + "]") if extra else _SEPARATORS
    )
    for line_no, line in enumerate(lines, 1):
        for cell_no, cell in enumerate(separators.split(line), 1):
            cell = cell.lstrip(_CELL_START)
            if len(cell) > 1 and cell[0] in _PREFIXES and not _NUMBER.fullmatch(cell):
                found.append((line_no, cell_no))
                if len(found) >= limit:
                    return found
    return found
