"""PDF active content read with a real PDF parser, pikepdf (QPDF), for ``block_active_content``.

Every object is read through QPDF, objects inside object streams included, with every filter
QPDF decodes; a PDF that is encrypted, or that QPDF cannot open or read without a warning (a
damaged file it would have to repair), fails closed, since another reader may see it
differently. The work is bounded: QPDF's decoding memory limits are lowered to the archive
budget, object streams are decoded at most to that budget in total, and the object count is
capped.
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
MAX_OBJECTS = 250_000  # objects in the cross-reference data
MAX_CONTAINER = 1_000_000  # items in one array or dictionary (qpdf's parser limit)
# QPDF has no memory limit for LZW, so a PDF that names it anywhere outside its compressed
# data (where a cross-reference or object stream would name it) is not decoded at all.
_LZW = re.compile(rb"/LZW(?:Decode)?(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)")


class _Unreadable(Exception):  # noqa: N818
    pass


def set_qpdf_limits(max_bytes: int) -> None:
    """Lower qpdf's process-wide decoding limits to ``max_bytes`` per stream and its container
    size limit, where they are unlimited or higher; never raise one that is lower. Raises
    ImportError if this pikepdf cannot set them."""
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
        "parser_max_container_size": MAX_CONTAINER,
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


def pdf_active_content(data: bytes, budget: int) -> str | None:
    """Why this PDF counts as active (or cannot be checked), or None if nothing listed is in
    it. ``budget`` is the bytes object streams may decode to, in total."""
    import pikepdf

    if _LZW.search(data):
        return "it uses LZW compression, which this check does not decode"
    try:
        with pikepdf.open(
            io.BytesIO(data), attempt_recovery=False, inherit_page_attributes=False
        ) as pdf:
            return _check(pdf, budget)
    except pikepdf.PasswordError:
        return "the PDF is encrypted, so its objects cannot be read"
    except _Unreadable as e:
        return str(e)
    except Exception:  # noqa: BLE001 - anything QPDF cannot read is never a pass
        return "the PDF cannot be read"


def _check(pdf: Any, budget: int) -> str | None:
    import pikepdf

    if pdf.is_encrypted:
        return "the PDF is encrypted, so its objects cannot be read"
    xref = pdf.get_xref_table()
    if len(xref) > MAX_OBJECTS:
        raise _Unreadable(f"it has more than {MAX_OBJECTS:,} objects to check")
    # Decode each object stream once here, so the total is known before QPDF parses them.
    for num in sorted({e.obj_stream_number for e in xref.values() if e.type == 2}):
        stream = pdf.get_object(num, 0)
        if not isinstance(stream, pikepdf.Stream):
            raise _Unreadable("an object stream cannot be read")
        budget -= len(stream.read_bytes())
        if budget < 0:
            raise _Unreadable("its object streams are too large to read")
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
