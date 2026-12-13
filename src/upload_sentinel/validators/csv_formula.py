"""Opt-in detection of spreadsheet formulas in CSV files (``block_csv_formulas``).

A spreadsheet that opens a CSV runs a cell starting with ``=``, ``+``, ``-`` or ``@`` (and a
few others) as a formula, which can fetch data, leak it, or run commands through DDE (OWASP
CSV Injection). This finds such cells. It splits on every separator a spreadsheet might use,
so it may see more cells than one program would; that only makes it stricter. A first line
``sep=X`` makes Excel split on ``X``, so ``X`` is split on too.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from upload_sentinel import _spec
from upload_sentinel.textutil import ascii_lower

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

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


def _pieces(pattern: re.Pattern[str], text: str, size: int = 1 << 16) -> Iterable[str]:
    """``pattern.split(text)``, split a block of about ``size`` characters at a time, so a file
    of many short rows or cells is never held as one list of them (that took about 18 times
    the file's size)."""
    return pattern.split(text) if len(text) <= size else _blocks(pattern, text, size)


def _blocks(pattern: re.Pattern[str], text: str, size: int) -> Iterator[str]:
    start = 0
    while len(text) - start > size:
        match = pattern.search(text, start + size)
        if match is None:
            break
        cut = match.start()
        if match.group() == "\n" and cut > start and text[cut - 1] == "\r":
            cut -= 1  # the search began inside a CR LF; the row ends before its CR
        yield from pattern.split(text[start:cut])
        start = match.end()
    yield from pattern.split(text[start:])


def formula_cells(data: bytes, limit: int = 5) -> list[tuple[int, int]] | None:
    """(line, cell) positions, counted from 1, of up to ``limit`` cells that start with a
    formula character, after leading spaces, vertical tabs, form feeds and quotes. A lone sign
    or a plain number is not a formula. None if the first line is an unusable ``sep=``."""
    found: list[tuple[int, int]] = []
    text = _decode(data)
    # Spreadsheets end a row at CR LF, LF or a bare CR.
    first_end = _LINES.search(text)
    extra = _sep_directive(text if first_end is None else text[: first_end.start()])
    if extra is None:
        return None
    separators = (
        re.compile("[" + re.escape(_SEPARATOR_CHARS + extra) + "]") if extra else _SEPARATORS
    )
    for line_no, line in enumerate(_pieces(_LINES, text), 1):
        for cell_no, cell in enumerate(_pieces(separators, line), 1):
            cell = cell.lstrip(_CELL_START)
            if len(cell) > 1 and cell[0] in _PREFIXES and not _NUMBER.fullmatch(cell):
                found.append((line_no, cell_no))
                if len(found) >= limit:
                    return found
    return found
