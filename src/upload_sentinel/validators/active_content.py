"""Opt-in detection of active content in documents (``block_active_content``).

Documents can carry code or files that a viewer runs or extracts: PDF JavaScript, launch
actions and embedded files; Office macros, ActiveX, embedded objects, remote templates and DDE;
OpenDocument scripts; RTF objects. Legacy binary Office files (OLE compound files) cannot be
checked here and fail. This reads the document's structure, not its text, and fails
closed: anything it cannot read (an encrypted PDF, an object stream it cannot decode) counts as
active, because what it hides is unknown.

It is pattern matching over the file's own syntax, not a full parser, so a clean result means
nothing listed here was found, not that the document is safe.
"""

from __future__ import annotations

import bisect
import copy
import re
import struct
import zlib
from typing import TYPE_CHECKING

from upload_sentinel import _spec
from upload_sentinel.textutil import ascii_lower, split_ext

if TYPE_CHECKING:
    import zipfile

_RULES = _spec.rules()["active_content"]
PDF_ACTIVE_NAMES = frozenset(n.encode("latin-1") for n in _RULES["pdf_names"])
# A reader accepts the header anywhere in the first 1024 bytes.
_PDF_HEADER_WINDOW = 1024

# A PDF name: "/" then regular characters (anything but white space and delimiters).
_NAME = re.compile(rb"/([^\x00\t\n\f\r ()<>\[\]{}/%]*)")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# Readers accept the keyword followed by spaces or tabs, then CR LF, LF or a lone CR.
_STREAM = re.compile(rb"(?<!end)stream[ \t]*(?:\r\n|\r|\n)")
# A stream key given as an indirect reference: its value is elsewhere in the file.
_INDIRECT_KEY = re.compile(rb"/(?:Filter|F|DecodeParms|DP)\s+\d+\s+\d+\s+R\b")
_OBJ = re.compile(rb"\bobj\b")


def is_pdf(data: bytes, ext: str) -> bool:
    return ext == ".pdf" or b"%PDF-" in data[:_PDF_HEADER_WINDOW]


def _decode_name(name: bytes) -> bytes:
    return _HEX_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), name)


def _names(chunk: bytes) -> set[bytes]:
    """Every name in ``chunk``, with ``#xx`` escapes decoded as a reader decodes them."""
    if chunk.count(b"#") > 1024:
        return {_decode_name(m[1]) for m in _NAME.finditer(chunk)}
    # Few escapes: collect the distinct names first, then decode only the escaped ones.
    names = {m[1] for m in _NAME.finditer(chunk)}
    escaped = [n for n in names if b"#" in n]
    if escaped:
        names.difference_update(escaped)
        names.update(_decode_name(n) for n in escaped)
    return names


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
        # Readers know an object stream from the cross-reference table, not its /Type; /First
        # is the key no other stream has.
        if b"ObjStm" not in names and b"First" not in names:
            continue
        if _INDIRECT_KEY.search(head):
            return "an object stream's encoding is stored elsewhere, so this check cannot read it"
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


# ---- Office Open XML and OpenDocument (ZIP packages) ----------------------------------

_MACRO_FILES = frozenset(_RULES["zip_macro_files"])
_ACTIVE_FOLDERS = frozenset(_RULES["zip_active_folders"])
_OLE_PREFIX = _RULES["zip_ole_object_prefix"]
_MACRO_PACKAGES = frozenset(_RULES["macro_package_extensions"])
_ODF_SCRIPT_FOLDERS = frozenset(_RULES["odf_script_folders"])
_RELATIONSHIP = re.compile(rb"<(?:\w+:)?Relationship\b[^>]*>", re.IGNORECASE)
_EXTERNAL = re.compile(rb"""\bTargetMode\s*=\s*["']External["']""")
_REMOTE_TYPE = re.compile(
    rb"""\bType\s*=\s*["'][^"']*/("""
    + b"|".join(re.escape(t.encode()) for t in _RULES["external_relationship_types"])
    + rb""")["']"""
)
_INSTR_OPEN = b"<w:instrText"
_INSTR_CLOSE = b"</w:instrText>"
_WORD_CHARS = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _instr_texts(xml: bytes) -> list[bytes]:
    """The text of every ``w:instrText`` element, as the regular expression
    ``<w:instrText\\b[^>]*>(.*?)</w:instrText>`` (DOTALL) finds it with ``findall``.

    A scan with ``find`` rather than that expression, which backtracks quadratically on many
    opening tags without a closing one. Once an opening tag has no ``>`` or no closing tag after
    it, no later one can have one either, so the scan stops there.
    """
    texts: list[bytes] = []
    find = xml.find
    n = len(xml)
    open_len, close_len = len(_INSTR_OPEN), len(_INSTR_CLOSE)
    start = find(_INSTR_OPEN)
    while start != -1:
        after = start + open_len
        if after < n and xml[after] in _WORD_CHARS:
            start = find(_INSTR_OPEN, start + 1)  # a longer name such as w:instrTextX
            continue
        tag_end = find(b">", after)
        if tag_end == -1:
            break
        close = find(_INSTR_CLOSE, tag_end + 1)
        if close == -1:
            break
        texts.append(xml[tag_end + 1 : close])
        start = find(_INSTR_OPEN, close + close_len)
    return texts


_INSTR_ATTR = re.compile(rb"""\bw:instr\s*=\s*["']([^"']*)["']""")
_DDE = re.compile(rb"(?:^|[\s{])DDE(?:AUTO)?\b", re.IGNORECASE)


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


def name_views(entries: list[zipfile.ZipInfo]) -> list[zipfile.ZipInfo]:
    """Each entry, plus a copy of it under every other name an extractor could give it: the
    name stored in the archive and any Info-ZIP Unicode Path name. Extractors differ on which
    one they write, so every name check runs on all of them."""
    views = []
    for e in entries:
        views.append(e)
        seen = {e.filename}
        for name in [e.orig_filename, *_unicode_path_names(e.extra)]:
            if name not in seen:
                seen.add(name)
                other = copy.copy(e)
                other.filename = name
                views.append(other)
    return views


def package_kind(entries: list[zipfile.ZipInfo]) -> str | None:
    """ "ooxml" if the ZIP has ``[Content_Types].xml`` (Office opens nothing without it),
    "odf" if it has ``mimetype`` or ``META-INF/manifest.xml``, else None."""
    names = {ascii_lower(e.filename) for e in entries}
    if "[content_types].xml" in names:
        return "ooxml"
    if "mimetype" in names or "meta-inf/manifest.xml" in names:
        return "odf"
    return None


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
    if kind == "odf":
        for e in entries:
            parts = [p for p in re.split(r"[/\\]", e.filename) if p]
            if len(parts) > 1 and parts[0] in _ODF_SCRIPT_FOLDERS:
                return f"it has OpenDocument macros or scripts ({e.filename!r})"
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
            return f"it has ActiveX controls ({e.filename!r})"
        if base.startswith(_OLE_PREFIX) and base.endswith(".bin"):
            return f"it embeds an OLE object ({e.filename!r})"
        if split_ext(base)[1] in _MACRO_PACKAGES:
            return f"it embeds a macro-enabled document ({e.filename!r})"
    for e in entries:
        name = ascii_lower(e.filename)
        if name == "[content_types].xml":
            if b"macroenabled" in read_entry(zf, e).lower():
                return "its content type is macro-enabled"
        elif name.endswith(".rels"):
            for rel in _RELATIONSHIP.finditer(read_entry(zf, e)):
                if _EXTERNAL.search(rel[0]) and _REMOTE_TYPE.search(rel[0]):
                    return f"it loads a template or object from elsewhere ({e.filename!r})"
        elif name.startswith("xl/externallinks/") and b"<ddelink" in read_entry(zf, e).lower():
            return "it has a DDE link"
        elif name.startswith("word/") and name.endswith(".xml"):
            body = read_entry(zf, e)
            # Word splits a field's code across runs, so join the pieces before matching.
            code = b"".join(_instr_texts(body))
            if _DDE.search(code) or any(_DDE.search(a) for a in _INSTR_ATTR.findall(body)):
                return f"it has a DDE field ({e.filename!r})"
    return None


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
