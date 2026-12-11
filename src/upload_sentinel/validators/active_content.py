"""Opt-in detection of active content in documents (``block_active_content``).

Documents can carry code or files that a viewer runs or extracts: PDF JavaScript, launch
actions and embedded files. This reads the document's structure, not its text, and fails
closed: anything it cannot read (an encrypted PDF, an object stream it cannot decode) counts as
active, because what it hides is unknown.

It is pattern matching over the file's own syntax, not a full parser, so a clean result means
nothing listed here was found, not that the document is safe.
"""

from __future__ import annotations

import bisect
import re
import zlib

from upload_sentinel import _spec

_RULES = _spec.rules()["active_content"]
PDF_ACTIVE_NAMES = frozenset(n.encode("latin-1") for n in _RULES["pdf_names"])
# A reader accepts the header anywhere in the first 1024 bytes.
_PDF_HEADER_WINDOW = 1024

# A PDF name: "/" then regular characters (anything but white space and delimiters).
_NAME = re.compile(rb"/([^\x00\t\n\f\r ()<>\[\]{}/%]*)")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_STREAM = re.compile(rb"(?<!end)stream\r?\n")
_OBJ = re.compile(rb"\bobj\b")


def is_pdf(data: bytes, ext: str) -> bool:
    return ext == ".pdf" or b"%PDF-" in data[:_PDF_HEADER_WINDOW]


def _names(chunk: bytes) -> set[bytes]:
    """Every name in ``chunk``, with ``#xx`` escapes decoded as a reader decodes them."""
    return {_HEX_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), m[1]) for m in _NAME.finditer(chunk)}


def _inflate(raw: bytes, budget: int) -> bytes | None:
    """Inflate a Flate stream to at most ``budget`` bytes; None if it is corrupt or larger."""
    d = zlib.decompressobj()
    try:
        out = d.decompress(raw, budget + 1)
    except zlib.error:
        return None
    if len(out) > budget or d.unconsumed_tail:
        return None
    return out


def pdf_active_content(data: bytes, max_bytes: int, max_ratio: int) -> str | None:
    """Why this PDF counts as active, or None if nothing listed was found.

    Names are read from the file and from every object stream, since a PDF 1.5+ writer may
    keep dictionaries only inside compressed object streams. Object streams are inflated
    within ``max_bytes`` in total and ``max_ratio`` times the file's size.
    """
    found = _names(data)
    if b"Encrypt" in found:
        return "the PDF is encrypted, so its objects cannot be read"
    budget = min(max_bytes, max_ratio * len(data))
    obj_ends = [o.end() for o in _OBJ.finditer(data)]
    for m in _STREAM.finditer(data):
        # The stream's dictionary sits between the "obj" keyword before it and "stream".
        i = bisect.bisect_right(obj_ends, m.start()) - 1
        head = data[obj_ends[i] if i >= 0 else 0 : m.start()]
        names = _names(head)
        if b"ObjStm" not in names:
            continue
        end = data.find(b"endstream", m.end())
        raw = data[m.end() : end if end != -1 else len(data)]
        filters = names & {
            b"FlateDecode", b"Fl", b"LZWDecode", b"LZW", b"ASCII85Decode", b"A85",
            b"ASCIIHexDecode", b"AHx", b"RunLengthDecode", b"RL", b"Crypt",
        }  # fmt: skip
        if b"DecodeParms" in names or b"DP" in names or not filters <= {b"FlateDecode", b"Fl"}:
            return "an object stream uses an encoding this check cannot read"
        if filters:
            inflated = _inflate(raw, budget)
            if inflated is None:
                return "an object stream is corrupt or too large to read"
            budget -= len(inflated)
            raw = inflated
        found |= _names(raw)
    hits = sorted(n.decode("latin-1") for n in found & PDF_ACTIVE_NAMES)
    if hits:
        return "the PDF uses " + ", ".join(f"/{h}" for h in hits)
    return None
