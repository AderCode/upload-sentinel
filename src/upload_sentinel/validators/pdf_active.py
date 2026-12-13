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
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from collections.abc import Callable

from upload_sentinel import _spec

_RULES = _spec.rules()["active_content"]
ACTIVE_NAMES = frozenset(n.encode("latin-1") for n in _RULES["pdf_names"])
# In QPDF's own output: a literal string (QPDF escapes its parentheses) or a hex string, and a
# name with its escapes already decoded.
_STRING = re.compile(rb"\((?:[^\\()]++|\\.)*+\)|<[0-9A-Fa-f]*+>", re.DOTALL)
_NAME = re.compile(rb"/([^\x00\t\n\f\r ()<>\[\]{}/%]+)")
MAX_OBJECTS = 100_000  # objects in the cross-reference data
# Tokens QPDF may parse into objects, in the file outside stream data and in every object
# stream: QPDF holds each as an object (about 200 bytes), so this bounds its memory.
MAX_TOKENS = 1_000_000
MAX_DEPTH = 500  # nested arrays and dictionaries; QPDF refuses deeper ones too

# The raw file is read once, token by token, by ``_scan``. Every pattern here is possessive
# or atomic, so no input makes one retry: the scan is linear in the bytes.
_WS = rb"[\x00\t\n\f\r ]*+"
_REGULAR = rb"[^\x00\t\n\f\r ()<>\[\]{}/%]"
_LEX = re.compile(
    _WS
    + rb"(%[^\r\n]*+|/"
    + _REGULAR
    + rb"*+|<<|>>|[\[\]{}]|<[0-9A-Fa-f\x00\t\n\f\r ]*+>?|\(|"
    + _REGULAR
    + rb"++|.)?",
    re.DOTALL,
)
_STRING_BODY = re.compile(rb"(?:[^\\()]++|\\.)*+", re.DOTALL)
_INTEGER = re.compile(rb"[+-]?[0-9]+")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# QPDF has no memory limit for LZW, so a PDF that names it (escapes decoded) where QPDF could
# use it is not decoded at all.
_LZW_NAMES = frozenset({b"/LZWDecode", b"/LZW"})
_WATCHED_NAMES = _LZW_NAMES | {b"/Size", b"/Index", b"/Length"}
_DELIMITERS = frozenset(b"<>[]{}()")
_LONGEST_WATCHED = 3 * max(len(n) for n in _WATCHED_NAMES)  # every character escaped as #xx


class _Unreadable(Exception):  # noqa: N818
    pass


class _TooMany(Exception):  # noqa: N818
    pass


class _TooManyObjects(Exception):  # noqa: N818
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


def _name(token: bytes) -> bytes:
    """A name token as QPDF reads it, ``#xx`` escapes decoded (only for names that could be
    one of the names this scan watches; others are returned as they are)."""
    if b"#" in token and len(token) <= _LONGEST_WATCHED:
        return _HEX_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), token)
    return token


def _value(token: bytes, cap: int) -> int:
    """The value of a non-negative integer token, or ``cap + 1`` if it is over ``cap``, by
    its digits alone (leading zeros and a ``+`` ignored), so no long number is converted."""
    digits = token.lstrip(b"+").lstrip(b"0")
    return cap + 1 if len(digits) > len(str(cap)) else min(int(digits or b"0"), cap + 1)


def _header_value(token: bytes, cap: int) -> int:
    """An object header's number or generation, read without converting a long number."""
    return -1 if token[:1] == b"-" else _value(token, cap)


def _too_many_objects(token: bytes) -> bool:
    """Whether an integer token (a count) is over ``MAX_OBJECTS``; a negative one never is."""
    return token[:1] != b"-" and _value(token, MAX_OBJECTS) > MAX_OBJECTS


def _scan(data: bytes, limit: int, objects: dict[int, tuple[int, int]] | None = None) -> int:
    """Read ``data`` once, token by token, as QPDF's tokenizer reads it, and return the number
    of tokens (at most ``limit``; past it, raise). Raise ``_Unreadable`` for what must not be
    read further: LZW named anywhere outside stream data, a /Size or /Index declaring more than
    ``MAX_OBJECTS`` entries (or not written as plain integers), an unterminated string, a stray
    delimiter, nesting deeper than ``MAX_DEPTH``, a ``<<`` or ``[`` still open at the end, or
    stream data that does not end where it should. With ``objects``, record where each
    ``N G obj`` header starts, with its number and generation (a number over ``MAX_OBJECTS``
    or a generation over 65,535 recorded as one more than that, a negative one as -1).

    A token is a comment, a name, ``<<``, ``>>``, ``[``, ``]``, ``{``, ``}``, a hex string, a
    literal string, or a run of regular characters; a literal string counts one more for each
    parenthesis nested in it. Stream data starts after the end of line that follows a
    ``stream`` keyword coming right after (comments aside) the ``>>`` that closes a top-level
    dictionary. It is the dictionary's /Length bytes when that is a direct integer, which must
    then be followed by ``endstream``; otherwise it runs to the first ``endstream``."""
    n = len(data)
    count = 0
    stack: list[bytes] = []  # open "<<" and "["
    # The last three tokens (comments aside), most recent last, with where the last two start;
    # and the watched name the last one is, if it is one.
    t1 = t2 = t3 = b""
    s2 = s3 = 0
    key = b""
    length: int | None = None  # /Length of the open top-level dictionary, if direct
    after_dict: int | None = -1  # /Length of a top-level dictionary just closed (-1: none)
    index: int | None = None  # integers read so far in an /Index array being read
    counted = 0  # the sum of its non-negative counts so far
    # Both patterns can match the empty string, so they match at every position.
    match = cast("Callable[[bytes, int], re.Match[bytes]]", _LEX.match)
    string_body = cast("Callable[[bytes, int], re.Match[bytes]]", _STRING_BODY.match)
    integer = _INTEGER.fullmatch
    p = 0
    while True:
        m = match(data, p)
        token = m[1]
        if token is None:
            if stack:
                raise _Unreadable("the PDF has unbalanced brackets")
            return count
        count += 1
        if count > limit:
            raise _TooMany
        first = token[0]
        start, p = m.start(1), m.end(1)
        if first == 0x25:  # % comment
            continue
        if index is not None and token != b"]" and not integer(token):
            raise _Unreadable("the PDF has an /Index that is not a list of integers")
        closed_dict = False
        if first == 0x28:  # ( literal string
            depth = 1
            while depth:
                p = string_body(data, p).end()
                if p >= n or data[p] == 0x5C:  # end of data, or a backslash ending it
                    raise _Unreadable("the PDF has an unterminated string")
                depth += 1 if data[p] == 0x28 else -1
                p += 1
                count += 1
                if count > limit:
                    raise _TooMany
        elif first in _DELIMITERS:
            if token == b"<<" or token == b"[":
                stack.append(token)
                if len(stack) > MAX_DEPTH:
                    raise _Unreadable(f"the PDF nests values more than {MAX_DEPTH} deep")
                if token == b"<<" and len(stack) == 1:
                    length = None
                if token == b"[" and key == b"/Index":
                    index = counted = 0
            elif token == b">>" or token == b"]":
                if not stack or stack.pop() != (b"<<" if token == b">>" else b"["):
                    raise _Unreadable("the PDF has unbalanced brackets")
                closed_dict = token == b">>" and not stack
                if index is not None and token == b"]":
                    if index % 2:
                        raise _TooManyObjects
                    index = None
            elif first == 0x3C and token[-1] != 0x3E:
                raise _Unreadable("the PDF has an unterminated hex string")
            elif token == b")" or token == b">":
                raise _Unreadable("the PDF has a stray delimiter")
        elif index is not None:
            index += 1
            if index % 2 == 0:  # a count
                if _too_many_objects(token):
                    raise _TooManyObjects
                counted += _value(token, MAX_OBJECTS) if first != 0x2D else 0
                if counted > MAX_OBJECTS:
                    raise _TooManyObjects
        elif key:
            if key == b"/Size":
                if integer(token) and _too_many_objects(token):
                    raise _TooManyObjects
            elif key == b"/Length" and len(stack) == 1 and stack[0] == b"<<":
                length = _value(token, n) if integer(token) and first != 0x2D else None
        elif token == b"R":
            if integer(t2) and integer(t3) and t1[:1] == b"/":
                name = _name(t1)
                if name == b"/Size" or name == b"/Index":
                    raise _Unreadable(f"the PDF gives {name.decode()} by reference")
                if name == b"/Length" and len(stack) == 1 and stack[0] == b"<<":
                    length = None
        elif token == b"obj":
            if objects is not None and integer(t2) and integer(t3):
                objects[s2] = (_header_value(t2, MAX_OBJECTS), _header_value(t3, 65_535))
                if len(objects) > MAX_OBJECTS:
                    raise _TooManyObjects
        elif token == b"stream" and after_dict != -1:
            p = _skip_stream_data(data, p, after_dict)
        if first == 0x2F:  # / name
            key = _name(token)
            if key in _LZW_NAMES:
                raise _Unreadable("it uses LZW compression, which this check does not decode")
            if key not in _WATCHED_NAMES:
                key = b""
        else:
            key = b""
        after_dict = length if closed_dict else -1
        t1, t2, t3, s2, s3 = t2, t3, token, s3, start


def _skip_stream_data(data: bytes, p: int, length: int | None) -> int:
    """The offset of the ``endstream`` that ends the stream data after the ``stream`` keyword
    ending at ``p``."""
    if data[p : p + 2] == b"\r\n":
        p += 2
    elif data[p : p + 1] in (b"\n", b"\r"):
        p += 1
    else:
        raise _Unreadable("the PDF has a stream keyword not followed by an end of line")
    if length is None:
        end = data.find(b"endstream", p)
        if end == -1:
            raise _Unreadable("the PDF has stream data with no endstream")
        return end
    m = cast("re.Match[bytes]", _LEX.match(data, p + length))  # it matches everywhere
    if p + length > len(data) or m[1] != b"endstream":
        raise _Unreadable("the PDF has stream data that does not end at its /Length")
    return m.start(1)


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

    objects: dict[int, tuple[int, int]] = {}
    try:
        tokens = MAX_TOKENS - _scan(data, MAX_TOKENS, objects)
    except _TooMany:
        return f"it has more than {MAX_TOKENS:,} values to check"
    except _TooManyObjects:
        return f"it has more than {MAX_OBJECTS:,} objects to check"
    except _Unreadable as e:
        return str(e)
    try:
        with pikepdf.open(
            io.BytesIO(data), attempt_recovery=False, inherit_page_attributes=False
        ) as pdf:
            return _check(pdf, budget, tokens, objects)
    except pikepdf.PasswordError:
        return "the PDF is encrypted, so its objects cannot be read"
    except _Unreadable as e:
        return str(e)
    except Exception:  # noqa: BLE001 - anything QPDF cannot read is never a pass
        return "the PDF cannot be read"


def _check(pdf: Any, budget: int, tokens: int, objects: dict[int, tuple[int, int]]) -> str | None:
    import pikepdf

    if pdf.is_encrypted:
        return "the PDF is encrypted, so its objects cannot be read"
    if int(pdf.trailer.get("/Size", 0)) > MAX_OBJECTS:
        raise _Unreadable(f"it has more than {MAX_OBJECTS:,} objects to check")
    xref = pdf.get_xref_table()
    if len(xref) > MAX_OBJECTS:
        raise _Unreadable(f"it has more than {MAX_OBJECTS:,} objects to check")
    # QPDF parses each object where the cross-reference data says it starts: that must be an
    # object header the scan read, never a place inside what it took for stream data, a
    # string or a comment, where it would not have counted what QPDF parses.
    for entry in xref.values():
        if entry.type == 1 and entry.offset not in objects:
            raise _Unreadable("an object is not where the PDF's cross-reference data says")
    # QPDF reads only the objects the cross-reference data lists as in use; another reader may
    # also take in an object whose number is listed as free or not listed at all.
    listed = {key for key, entry in xref.items() if entry.type in (1, 2)}
    for header in objects.values():
        if header not in listed:
            raise _Unreadable(
                "the PDF has an object its cross-reference data does not list, "
                "so readers may not agree on what it holds"
            )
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
        try:
            tokens -= _scan(decoded, tokens)
        except _TooMany:
            raise _Unreadable(f"it has more than {MAX_TOKENS:,} values to check") from None
        except _TooManyObjects:
            raise _Unreadable(f"it has more than {MAX_OBJECTS:,} objects to check") from None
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
