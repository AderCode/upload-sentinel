"""Text content: a file named as plain text must hold text (OWASP File Upload Cheat Sheet
§File Content Validation, ASVS 5.2.2).

Plain-text types have no signature, so the magic-bytes check cannot tell an executable named
``notes.txt`` from notes. This check can: such a file must not start like another known type
or have a PDF header in its first 1024 bytes, and must not hold NUL bytes, which text in UTF-8
and the single-byte encodings never does.
Text after a UTF-16 or UTF-32 byte order mark is decoded first and judged as characters.
Text that is not UTF-8 (a Latin-1 or Windows-1252 export) passes.
"""

from __future__ import annotations

import codecs
import itertools
from typing import TYPE_CHECKING

from upload_sentinel import _spec
from upload_sentinel.models import ValidationFinding, ValidationSeverity
from upload_sentinel.validators.active_content import is_pdf
from upload_sentinel.validators.magic_bytes import SIGNATURES

if TYPE_CHECKING:
    from collections.abc import Iterable

OWASP_REF = "File Content Validation"

_TC = _spec.rules()["text_content"]
TEXT_EXTENSIONS: frozenset[str] = frozenset(_TC["extensions"])

_EXEMPT = {(int(s["offset"]), bytes.fromhex(s["hex"])) for s in _TC["signature_exempt"]}
# Executables first, then every other type's signatures in file order; first match names it.
_STARTS: list[tuple[int, bytes, str]] = [
    (int(s["offset"]), bytes.fromhex(s["hex"]), str(s["description"]))
    for s in _TC["executable_signatures"]
] + [
    (off, sig, desc)
    for sigs in SIGNATURES.values()
    for off, sig, desc in sigs
    if (off, sig) not in _EXEMPT
]
# PDF readers find a PDF's header anywhere in its first 1024 bytes, as the active-content
# check does.
HEAD_SPAN = max(1024, *(off + len(sig) for off, sig, _ in _STARTS))

# UTF-32 first: its little-endian mark starts with UTF-16's.
_BOMS = [
    (codecs.BOM_UTF32_LE, "utf-32-le", "UTF-32"),
    (codecs.BOM_UTF32_BE, "utf-32-be", "UTF-32"),
    (codecs.BOM_UTF16_LE, "utf-16-le", "UTF-16"),
    (codecs.BOM_UTF16_BE, "utf-16-be", "UTF-16"),
]
PIECE = 1 << 20


def _starts_like(head: bytes) -> str | None:
    for off, sig, desc in _STARTS:
        if head[off : off + len(sig)] == sig:
            return desc
    return "PDF document" if is_pdf(head, "") else None


def why_not_text(pieces: Iterable[bytes]) -> str | None:
    """Why the bytes, given in order as ``pieces``, are not plain text, or None if they are.

    Reads each piece once and keeps none of them, so a large file or archive entry can be
    judged without holding it whole."""
    it = iter(pieces)
    first: list[bytes] = []
    head = b""
    for piece in it:
        first.append(piece)
        head += piece[: HEAD_SPAN - len(head)]
        if len(head) >= HEAD_SPAN:
            break
    found = _starts_like(head)
    if found is not None:
        return f"starts like another type of file: {found}"
    rest = itertools.chain(first, it)
    marked = next((m for m in _BOMS if head.startswith(m[0])), None)
    if marked is None:
        for piece in rest:
            if b"\x00" in piece:
                return "holds NUL bytes, which text does not"
        return None
    bom, encoding, label = marked
    decoder = codecs.getincrementaldecoder(encoding)("strict")
    skip = len(bom)
    try:
        for piece in rest:
            text = decoder.decode(piece[skip:])
            skip = max(0, skip - len(piece))
            if "\x00" in text:
                return f"holds NUL characters in its {label} text"
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return f"starts with a {label} byte order mark but is not valid {label}"
    return None


def pieces_of(data: bytes) -> Iterable[bytes]:
    return (data[i : i + PIECE] for i in range(0, max(len(data), 1), PIECE))


def check_text(data: bytes, ext: str) -> ValidationFinding:
    """The one ``text_content`` finding for a file whose extension names plain text."""
    why = why_not_text(pieces_of(data))
    if why is None:
        return ValidationFinding(
            check="text_content",
            severity=ValidationSeverity.INFO,
            message=f"Content is plain text, as '{ext}' says",
            owasp_reference=OWASP_REF,
            passed=True,
        )
    return ValidationFinding(
        check="text_content",
        severity=ValidationSeverity.HIGH,
        message=f"File named '{ext}' is not plain text: it {why}",
        owasp_reference=OWASP_REF,
        passed=False,
        details=(
            "A text type has no signature to check, so its content is: it must not be another "
            "type of file and must not hold binary data."
        ),
    )
