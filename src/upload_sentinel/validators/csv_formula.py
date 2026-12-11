"""Opt-in detection of spreadsheet formulas in CSV files (``block_csv_formulas``).

A spreadsheet that opens a CSV runs a cell starting with ``=``, ``+``, ``-`` or ``@`` (and a
few others) as a formula, which can fetch data, leak it, or run commands through DDE (OWASP
CSV Injection). This finds such cells. It splits on every separator a spreadsheet might use,
so it may see more cells than one program would; that only makes it stricter.
"""

from __future__ import annotations

import re

from upload_sentinel import _spec

_RULES = _spec.rules()["csv_formulas"]
CSV_EXTENSIONS = frozenset(_RULES["extensions"])
_PREFIXES = frozenset(_RULES["formula_prefixes"])
_LINES = re.compile(r"\r\n|\r|\n")
_SEPARATORS = re.compile("[" + re.escape("".join(_RULES["separators"])) + "]")
# A plain number, optionally quoted, is data even with a sign: -1200, +35.50, -1.5e3.
_NUMBER = re.compile(r'[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"?\s*')


def _decode(data: bytes) -> str:
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", errors="replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # every byte maps, so ASCII prefixes are still seen


def formula_cells(data: bytes, limit: int = 5) -> list[tuple[int, int]]:
    """(line, cell) positions, counted from 1, of up to ``limit`` cells that start with a
    formula character, after leading spaces and one opening quote. A lone sign or a plain
    number is not a formula."""
    found: list[tuple[int, int]] = []
    # Spreadsheets end a row at CR LF, LF or a bare CR.
    for line_no, line in enumerate(_LINES.split(_decode(data)), 1):
        for cell_no, cell in enumerate(_SEPARATORS.split(line), 1):
            cell = cell.lstrip(" ")
            if cell.startswith('"'):
                cell = cell[1:]
            if len(cell) > 1 and cell[0] in _PREFIXES and not _NUMBER.fullmatch(cell):
                found.append((line_no, cell_no))
                if len(found) >= limit:
                    return found
    return found
