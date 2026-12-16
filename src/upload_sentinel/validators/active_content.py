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
from upload_sentinel.textutil import ascii_lower, entry_name_parts, split_ext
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


def unicode_path_bytes(extra: bytes) -> list[bytes]:
    """The raw names in Info-ZIP Unicode Path extra fields (0x7075: version, CRC-32, UTF-8 name).

    Read here rather than taken from zipfile, which applies the field on some Python versions
    and not others. The CRC is not checked: an extractor that ignores it would use the name.
    """
    names, i = [], 0
    while i + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, i)
        body = extra[i + 4 : i + 4 + size]
        if kind == 0x7075 and len(body) > 5:
            names.append(body[5:])
        i += 4 + size
    return names


def _unicode_path_names(extra: bytes) -> list[str]:
    return [name.decode("utf-8", "replace") for name in unicode_path_bytes(extra)]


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
        seen: set[str] = set()
        # The stored name itself, not ``e.filename``, where zipfile on Windows turns each
        # backslash into a slash: every platform must read the same names.
        for name in [e.orig_filename, *_raw_utf8_name(e), *_unicode_path_names(e.extra)]:
            if name not in seen:
                seen.add(name)
                if name == e.filename:
                    views.append(e)
                else:
                    other = copy.copy(e)
                    other.filename = name
                    views.append(other)
    return views


# An OPC interleaved piece: a part stored across entries ``part/[0].piece`` to
# ``part/[n].last.piece``.
_PIECE = re.compile(r"\[[0-9]+\]\.(?:last\.)?piece")


def _is_piece(part: str) -> bool:
    return _PIECE.fullmatch(ascii_lower(part)) is not None


def package_kind(entries: list[zipfile.ZipInfo]) -> str | None:
    """ "ooxml" if the ZIP has ``[Content_Types].xml`` (Office opens nothing without it), whole
    or in pieces, "odf" if it has ``mimetype`` or ``META-INF/manifest.xml``, "both" if it has
    both (each application may open it, so both rule sets apply), else None. Every name an
    entry goes by counts."""
    names = set()
    for v in name_views(entries):
        parts = entry_name_parts(v.filename)
        names.add(ascii_lower("/".join(parts)))
        if parts and _is_piece(parts[-1]):
            names.add(ascii_lower("/".join(parts[:-1])))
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
            parts = entry_name_parts(e.filename)
            if len(parts) > 1 and parts[0] in _ODF_SCRIPT_FOLDERS:
                return f"it has OpenDocument macros or scripts ({e.filename!r})"
        if kind == "odf":
            return None
    for e in entries:
        parts = entry_name_parts(e.filename)
        if not parts:
            continue
        if _is_piece(parts[-1]):
            return f"it has a part stored in pieces, which cannot be checked ({e.filename!r})"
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


# Word reads data as RTF if it starts with "{\rt" after ASCII white space and UTF-8 BOMs. Any
# mix of white space and BOM bytes is skipped (a superset, so more data is judged as RTF): one
# character class scans in a single fast pass, where an alternation would be several times
# slower on a long run.
_RTF_PAD = rb"[ \t\n\r\f\v\xbb\xbf\xef]*+"
_RTF_START = re.compile(_RTF_PAD + rb"\{\\rt")
# A head that ends before it could show that: all padding, perhaps with the start of "{\rt".
_RTF_UNDECIDED = re.compile(_RTF_PAD + rb"(?:\{(?:\\r?)?)?\Z")


def is_rtf(data: bytes, ext: str) -> bool:
    return ext == ".rtf" or _RTF_START.match(data) is not None


def may_be_rtf(head: bytes) -> bool:
    """True if data starting with ``head`` (a cut-off start) could still be RTF."""
    return _RTF_START.match(head) is not None or _RTF_UNDECIDED.match(head) is not None


def rtf_active_content(data: bytes) -> str | None:
    """RTF objects (\\object, \\objdata, \\objupdate...) embed OLE objects, the usual carrier
    of RTF exploits; any control word starting \\obj counts, in any case."""
    m = _RTF_OBJECT.search(data)
    return f"it embeds an object ({m[0].decode('latin-1')})" if m else None


# ---- Flat OpenDocument (one XML file) ---------------------------------------------------

_FLAT_ODF_EXTENSIONS = frozenset({".fodt", ".fods", ".fodp", ".fodg"})
_OFFICE_NS = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
_SCRIPT_NS = "urn:oasis:names:tc:opendocument:xmlns:script:1.0"
_FLAT_ODF_MAX_ELEMENTS = 500_000
_FLAT_ODF_PIECE = 1 << 20


def is_flat_odf(data: bytes, ext: str) -> bool:
    """A flat OpenDocument file (a whole document in one XML file), by its name, or by its
    bytes: XML naming the OpenDocument office namespace near its start. LibreOffice opens one
    by its content, whatever it is called."""
    if ext in _FLAT_ODF_EXTENSIONS:
        return True
    head = data[:65536]
    return head.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"<" and _OFFICE_NS.encode() in head


class _FlatOdfStop(Exception):  # noqa: N818 - control flow
    pass


class _FlatOdfState:
    def __init__(self) -> None:
        self.root = ""
        self.left = _FLAT_ODF_MAX_ELEMENTS
        self.found = ""


def flat_odf_active_content(data: bytes, ext: str) -> tuple[bool, str | None]:
    """(whether it is a flat OpenDocument file, why it counts as active or None): active if
    it has an ``office:scripts`` element or any element in the script namespace (macros and
    event bindings). The XML is parsed with namespaces; one that is not well-formed, declares
    a DTD or entities, or has too many elements fails, unless it turns out not to be a flat
    OpenDocument file at all."""
    # DTDs and entity declarations are refused below, so no external entity or expansion.
    # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
    from xml.parsers import expat

    parser = expat.ParserCreate(namespace_separator=" ")
    state = _FlatOdfState()

    def start(name: str, _attrs: dict[str, str]) -> None:
        if not state.root:
            state.root = name
            if name != f"{_OFFICE_NS} document" and ext not in _FLAT_ODF_EXTENSIONS:
                raise _FlatOdfStop  # not a flat OpenDocument file
        state.left -= 1
        if state.left < 0:
            state.found = f"it has more than {_FLAT_ODF_MAX_ELEMENTS:,} XML elements"
            raise _FlatOdfStop
        if name == f"{_OFFICE_NS} scripts" or name.startswith(f"{_SCRIPT_NS} "):
            state.found = "it has OpenDocument scripts or macro bindings"
            raise _FlatOdfStop

    def refuse(*_: object) -> None:
        raise expat.ExpatError("DTD or entity declaration")

    parser.StartElementHandler = start
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    named = ext in _FLAT_ODF_EXTENSIONS
    try:
        for at in range(0, len(data), _FLAT_ODF_PIECE):
            parser.Parse(data[at : at + _FLAT_ODF_PIECE], False)
        parser.Parse(b"", True)
    except _FlatOdfStop:
        found = state.found or None
        return named or found is not None, found
    except (expat.ExpatError, ValueError, UnicodeError):
        if not named and state.root and state.root != f"{_OFFICE_NS} document":
            return False, None
        return True, "it is a flat OpenDocument file that cannot be read as XML"
    return named or state.root == f"{_OFFICE_NS} document", None
