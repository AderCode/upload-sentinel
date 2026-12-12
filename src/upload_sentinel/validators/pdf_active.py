"""PDF active content read with a real PDF parser, pikepdf (QPDF), for ``block_active_content``.

Every object is read through QPDF, objects inside object streams included, with every filter
QPDF decodes; a PDF that is encrypted, or that QPDF cannot open or read without a warning (a
damaged file it would have to repair), fails closed, since another reader may see it
differently. The work is bounded: QPDF's decoding memory limits are lowered to the archive
budget, object streams are decoded at most to that budget in total (never with LZW, which QPDF
decodes without a memory limit), and the objects and the values QPDF would parse are counted
before it parses them.
"""

from __future__ import annotations

import io
import re
from typing import Any

from upload_sentinel import _spec

_RULES = _spec.rules()["active_content"]
ACTIVE_NAMES = frozenset(n.encode("latin-1") for n in _RULES["pdf_names"])
# In QPDF's own output: a literal string (QPDF escapes its parentheses) or a hex string, and a
# name with its escapes already decoded.
_STRING = re.compile(rb"\((?:[^\\()]|\\.)*\)|<[0-9A-Fa-f]*>", re.DOTALL)
_NAME = re.compile(rb"/([^\x00\t\n\f\r ()<>\[\]{}/%]+)")
MAX_OBJECTS = 100_000  # objects in the cross-reference data
# Tokens QPDF may parse into objects, in the file outside stream data and in every object
# stream: QPDF holds each as an object (about 200 bytes), so this bounds its memory.
MAX_TOKENS = 1_000_000


def _name_pattern(name: str) -> str:
    """A name as it may be written: any character as itself or as a ``#xx`` escape."""
    return "/" + "".join(f"(?:{re.escape(c)}|#{ord(c):02x})" for c in name)


# Declared entry counts, read from the raw bytes before QPDF builds its cross-reference table
# (which costs memory per entry, and a compressed cross-reference stream can declare millions
# in a few bytes). Over-matching (other keys, case) can only make the check stricter.
_SIZE = re.compile((_name_pattern("Size") + r"\s*(\d+)").encode(), re.IGNORECASE)
_INDEX = re.compile((_name_pattern("Index") + r"\s*\[([\d\s]*)\]").encode(), re.IGNORECASE)
_RAW_NAME = re.compile(rb"/([^\x00\t\n\f\r ()<>\[\]{}/%]*)")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# QPDF has no memory limit for LZW, so a PDF that names it (escapes decoded) where QPDF could
# use it is not decoded at all.
_LZW_NAMES = frozenset({b"LZWDecode", b"LZW"})
# Stream data (skipped when counting tokens) and the tokens QPDF turns into objects. Strings
# with unescaped nested parentheses, and comments, are over-counted, which is only stricter.
_STREAM_DATA = re.compile(rb"(?<![A-Za-z])stream(?:\r\n|\r|\n).*?endstream", re.DOTALL)
_TOKEN = re.compile(
    rb"\((?:[^\\()]|\\.)*\)|<[0-9A-Fa-f\s]*>|<<|>>|[\[\]{}]"
    rb"|/[^\x00\t\n\f\r ()<>\[\]{}/%]*|[^\x00\t\n\f\r ()<>\[\]{}/%]+",
    re.DOTALL,
)


class _Unreadable(Exception):  # noqa: N818
    pass


def set_qpdf_limits(max_bytes: int) -> None:
    """Lower qpdf's process-wide decoding memory limits to ``max_bytes`` per stream, where they
    are unlimited or higher; never raise one that is lower. Raises ImportError if this pikepdf
    cannot set them."""
    from pikepdf import settings

    if not hasattr(settings, "set_qpdf_limits"):
        raise ImportError(
            "block_active_content needs a pikepdf that can set qpdf's limits: "
            "pip install --upgrade 'upload-sentinel[pdf]'"
        )
    current = settings.get_qpdf_limits()
    wanted = {
        "flate_max_memory": max_bytes,
        "png_max_memory": max_bytes,
        "tiff_max_memory": max_bytes,
        "run_length_max_memory": max_bytes,
        "dct_max_memory": max_bytes,
    }
    lower: dict[str, Any] = {
        k: v for k, v in wanted.items() if current.get(k) in (0, None) or current[k] > v
    }
    if lower:
        settings.set_qpdf_limits(**lower)


def _names(obj: Any) -> set[bytes]:
    """The names in an object as QPDF writes it back out (escapes decoded, references left as
    references), strings removed first so a name-like run inside a string does not count."""
    import pikepdf

    if isinstance(obj, pikepdf.Stream):
        obj = obj.stream_dict
    text = obj.unparse(resolved=True) if isinstance(obj, pikepdf.Object) else b""
    return set(_NAME.findall(_STRING.sub(b" ", text)))


def _raw_names(data: bytes) -> set[bytes]:
    """Every name in the raw bytes, ``#xx`` escapes decoded as QPDF decodes them."""
    names = set(_RAW_NAME.findall(data))
    escaped = {n for n in names if b"#" in n}
    return (names - escaped) | {
        _HEX_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), n) for n in escaped
    }


def _declared_entries(data: bytes) -> int:
    """The most cross-reference entries any /Size or /Index in the file declares."""
    most = 0
    for m in _SIZE.finditer(data):
        most = max(most, int(m[1][:12]))
    for m in _INDEX.finditer(data):
        counts = m[1].split()[1::2]
        most = max(most, sum(int(c[:12]) for c in counts))
    return most


def _tokens(data: bytes, limit: int = MAX_TOKENS) -> int:
    """Tokens in ``data``, counted up to one past ``limit`` (no list of them is built)."""
    n = 0
    for _ in _TOKEN.finditer(data):
        n += 1
        if n > limit:
            break
    return n


def _filters(stream: Any) -> set[str]:
    """The filter names of a stream, as QPDF resolves them (a name or an array of names)."""
    import pikepdf

    value = stream.stream_dict.get("/Filter")
    items = list(value) if isinstance(value, pikepdf.Array) else [value]
    return {str(v) for v in items if isinstance(v, pikepdf.Name)}


def pdf_active_content(data: bytes, budget: int) -> str | None:
    """Why this PDF counts as active (or cannot be checked), or None if nothing listed is in
    it. ``budget`` is the bytes object streams may decode to, in total."""
    import pikepdf

    if _declared_entries(data) > MAX_OBJECTS:
        return f"it has more than {MAX_OBJECTS:,} objects to check"
    if _LZW_NAMES & _raw_names(data):
        return "it uses LZW compression, which this check does not decode"
    tokens = MAX_TOKENS - _tokens(_STREAM_DATA.sub(b" ", data))
    if tokens < 0:
        return f"it has more than {MAX_TOKENS:,} values to check"
    try:
        with pikepdf.open(
            io.BytesIO(data), attempt_recovery=False, inherit_page_attributes=False
        ) as pdf:
            return _check(pdf, budget, tokens)
    except pikepdf.PasswordError:
        return "the PDF is encrypted, so its objects cannot be read"
    except _Unreadable as e:
        return str(e)
    except Exception:  # noqa: BLE001 - anything QPDF cannot read is never a pass
        return "the PDF cannot be read"


def _check(pdf: Any, budget: int, tokens: int) -> str | None:
    import pikepdf

    if pdf.is_encrypted:
        return "the PDF is encrypted, so its objects cannot be read"
    if int(pdf.trailer.get("/Size", 0)) > MAX_OBJECTS:
        raise _Unreadable(f"it has more than {MAX_OBJECTS:,} objects to check")
    xref = pdf.get_xref_table()
    if len(xref) > MAX_OBJECTS:
        raise _Unreadable(f"it has more than {MAX_OBJECTS:,} objects to check")
    # Decode each object stream once here, so the total is known before QPDF parses them.
    for num in sorted({e.obj_stream_number for e in xref.values() if e.type == 2}):
        stream = pdf.get_object(num, 0)
        if not isinstance(stream, pikepdf.Stream):
            raise _Unreadable("an object stream cannot be read")
        if _filters(stream) & {"/LZWDecode", "/LZW"}:
            raise _Unreadable("it uses LZW compression, which this check does not decode")
        decoded = stream.read_bytes()
        budget -= len(decoded)
        if budget < 0:
            raise _Unreadable("its object streams are too large to read")
        tokens -= _tokens(decoded, tokens)
        if tokens < 0:
            raise _Unreadable(f"it has more than {MAX_TOKENS:,} values to check")
    found: set[bytes] = _names(pdf.trailer)
    for (num, gen), entry in xref.items():
        if entry.type in (1, 2):
            found |= _names(pdf.get_object(num, gen))
    if pdf.get_warnings():
        return "the PDF is damaged, so readers may not agree on what it holds"
    hits = sorted(n.decode("latin-1") for n in found & ACTIVE_NAMES)
    if hits:
        return "the PDF uses " + ", ".join("/" + h for h in hits)
    return None
