"""Opt-in detection of active content in documents (``block_active_content``).

Documents can carry code or files that a viewer runs or extracts: PDF JavaScript, launch
actions and embedded files; Office macros, ActiveX, embedded objects, remote templates and DDE;
OpenDocument scripts; RTF objects. Legacy binary Office files (OLE compound files) cannot be
checked here and fail. PDFs are read with pikepdf (``pdf_active``) and Office XML parts with
an XML parser (``office_xml``); anything that cannot be read counts as active, because what it
hides is unknown. A clean result means nothing listed here was found, not that the document is
safe.
"""

from __future__ import annotations

import copy
import re
import struct
from typing import TYPE_CHECKING

from upload_sentinel import _spec
from upload_sentinel.textutil import ascii_lower, split_ext
from upload_sentinel.validators.office_xml import ooxml_parts_active

if TYPE_CHECKING:
    import zipfile

_RULES = _spec.rules()["active_content"]
# A reader accepts the header anywhere in the first 1024 bytes.
_PDF_HEADER_WINDOW = 1024


def is_pdf(data: bytes, ext: str) -> bool:
    return ext == ".pdf" or b"%PDF-" in data[:_PDF_HEADER_WINDOW]


# ---- Office Open XML and OpenDocument (ZIP packages) ----------------------------------

_MACRO_FILES = frozenset(_RULES["zip_macro_files"])
_ACTIVE_FOLDERS = frozenset(_RULES["zip_active_folders"])
_OLE_PREFIX = _RULES["zip_ole_object_prefix"]
_MACRO_PACKAGES = frozenset(_RULES["macro_package_extensions"])
_ODF_SCRIPT_FOLDERS = frozenset(_RULES["odf_script_folders"])


def _unicode_path_names(extra: bytes) -> list[str]:
    """Names in Info-ZIP Unicode Path extra fields (0x7075: version, CRC-32, UTF-8 name).

    Read here rather than taken from zipfile, which applies the field on some Python versions
    and not others. The CRC is not checked: an extractor that ignores it would use the name.
    """
    names, i = [], 0
    while i + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, i)
        body = extra[i + 4 : i + 4 + size]
        if kind == 0x7075 and len(body) > 5:
            names.append(body[5:].decode("utf-8", "replace"))
        i += 4 + size
    return names


# A well-formed UTF-8 sequence of two to four bytes: a name with one can show characters that
# its CP437 reading does not.
_UTF8_MULTIBYTE = re.compile(
    rb"[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}"
)


def _has_multibyte_utf8(raw: bytes) -> bool:
    return _UTF8_MULTIBYTE.search(raw) is not None


def _raw_utf8_name(e: zipfile.ZipInfo) -> list[str]:
    """The stored name read as UTF-8 when the entry does not say it is UTF-8 (flag bit 11 clear)
    but its bytes hold UTF-8: Info-ZIP on Linux writes and extracts names as raw bytes. Bytes
    that are not UTF-8 are read as U+FFFD, so one stray byte cannot hide the rest."""
    if e.flag_bits & 0x800:
        return []
    raw = e.orig_filename.encode("cp437")
    try:
        return [raw.decode("utf-8")]
    except UnicodeError:
        # Extractors write the bytes as they are, so a byte that is not UTF-8 does not stop the
        # rest of the name from showing as UTF-8: it becomes U+FFFD and the rest is checked.
        return [raw.decode("utf-8", "replace")] if _has_multibyte_utf8(raw) else []


def name_views(entries: list[zipfile.ZipInfo]) -> list[zipfile.ZipInfo]:
    """Each entry, plus a copy of it under every other name an extractor could give it: the
    name stored in the archive, its bytes read as UTF-8, and any Info-ZIP Unicode Path name.
    Extractors differ on which one they write, so every name check runs on all of them."""
    views = []
    for e in entries:
        views.append(e)
        seen = {e.filename}
        for name in [e.orig_filename, *_raw_utf8_name(e), *_unicode_path_names(e.extra)]:
            if name not in seen:
                seen.add(name)
                other = copy.copy(e)
                other.filename = name
                views.append(other)
    return views


def package_kind(entries: list[zipfile.ZipInfo]) -> str | None:
    """ "ooxml" if the ZIP has ``[Content_Types].xml`` (Office opens nothing without it),
    "odf" if it has ``mimetype`` or ``META-INF/manifest.xml``, "both" if it has both (each
    application may open it, so both rule sets apply), else None. Every name an entry goes by
    counts."""
    names = {ascii_lower(v.filename) for v in name_views(entries)}
    ooxml = "[content_types].xml" in names
    odf = "mimetype" in names or "meta-inf/manifest.xml" in names
    if ooxml and odf:
        return "both"
    return "ooxml" if ooxml else "odf" if odf else None


def read_entry(zf: zipfile.ZipFile, e: zipfile.ZipInfo) -> bytes:
    """An entry's data, never more than its declared size: an entry that holds more raises."""
    with zf.open(e) as f:
        data = f.read(e.file_size + 1)
    if len(data) != e.file_size:
        raise ValueError("entry does not hold its declared size")
    return data


def zip_active_content(
    zf: zipfile.ZipFile, entries: list[zipfile.ZipInfo], kind: str
) -> str | None:
    """Why this Office (``kind`` "ooxml") or OpenDocument ("odf") package counts as active.

    Its own parts only. Office: macro projects, ActiveX controls, embedded OLE objects or
    macro-enabled packages, a macro-enabled content type, relationships that fetch a template
    or object from elsewhere, DDE fields and links. OpenDocument: Basic or script folders.
    """
    if kind in ("odf", "both"):
        for e in entries:
            parts = [p for p in re.split(r"[/\\]", e.filename) if p]
            if len(parts) > 1 and parts[0] in _ODF_SCRIPT_FOLDERS:
                return f"it has OpenDocument macros or scripts ({e.filename!r})"
        if kind == "odf":
            return None
    for e in entries:
        parts = [p for p in re.split(r"[/\\]", e.filename) if p]
        if not parts:
            continue
        base = ascii_lower(parts[-1])
        folders = {ascii_lower(p) for p in parts[:-1]}
        if base in _MACRO_FILES:
            return f"it has a macro project ({e.filename!r})"
        if folders & _ACTIVE_FOLDERS:
            return f"it has ActiveX controls or Excel 4.0 macro sheets ({e.filename!r})"
        if base.startswith(_OLE_PREFIX) and base.endswith(".bin"):
            return f"it embeds an OLE object ({e.filename!r})"
        if split_ext(base)[1] in _MACRO_PACKAGES:
            return f"it embeds a macro-enabled document ({e.filename!r})"
    return ooxml_parts_active(zf, entries)


# ---- RTF and legacy binary Office ------------------------------------------------------

_RTF_OBJECT = re.compile(rb"\\obj[a-z]*", re.IGNORECASE)
CFB_SIGNATURE = bytes.fromhex("d0cf11e0a1b11ae1")


def is_rtf(data: bytes, ext: str) -> bool:
    return ext == ".rtf" or data[:5] == b"{\\rtf"


def rtf_active_content(data: bytes) -> str | None:
    """RTF objects (\\object, \\objdata, \\objupdate...) embed OLE objects, the usual carrier
    of RTF exploits; any control word starting \\obj counts, in any case."""
    m = _RTF_OBJECT.search(data)
    return f"it embeds an object ({m[0].decode('latin-1')})" if m else None
