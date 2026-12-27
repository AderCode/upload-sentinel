"""Office Open XML parts read with an XML parser, for ``block_active_content``.

Every part a reader would parse as XML (by its name or by its content type) is parsed with
Python's expat, so character references are decoded and elements are matched by namespace,
whatever prefix a document uses. A part with a DTD or an entity declaration, or that is not
well-formed, cannot be judged and fails. Parts are fed to the parser in pieces, never more than
their declared size, so memory does not grow with a part's size.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import unquote

# Expat with any DTD or entity declaration refused (``_refuse`` below), so neither external
# entities nor entity expansion can happen; defusedxml would add a dependency for the same.
# nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
from xml.parsers import expat

from upload_sentinel import _spec
from upload_sentinel.textutil import ascii_lower, split_ext

if TYPE_CHECKING:
    import zipfile

_RULES = _spec.rules()["active_content"]
_PIECE = 1 << 20
# Namespaces a reader honours (transitional and strict), plus none: an element without one
# is matched too, which can only make the check stricter.
_T, _S = "http://schemas.openxmlformats.org/", "http://purl.oclc.org/ooxml/"
_RELS_NS = frozenset({_T + "package/2006/relationships", ""})
_TYPES_NS = frozenset({_T + "package/2006/content-types", ""})
_WORD_NS = frozenset({_T + "wordprocessingml/2006/main", _S + "wordprocessingml/main", ""})
_SHEET_NS = frozenset({_T + "spreadsheetml/2006/main", _S + "spreadsheetml/main", ""})
_REMOTE_TYPES = tuple("/" + ascii_lower(t) for t in _RULES["external_relationship_types"])
_MACRO_TYPES = tuple("/" + ascii_lower(t) for t in _RULES["macro_relationship_types"])
_MACRO_TYPE_WORDS = re.compile("|".join(map(re.escape, _RULES["macro_content_type_words"])))
_CONTROL_TYPES = tuple("/" + ascii_lower(t) for t in _RULES["control_relationship_types"])
_CONTROL_TYPE_WORDS = re.compile("|".join(map(re.escape, _RULES["control_content_type_words"])))
# An ActiveX control's own part: its root element, in the ActiveX namespace only.
_OCX = "http://schemas.microsoft.com/office/2006/activeX ocx"


def _names(namespaces: frozenset[str], local: str) -> frozenset[str]:
    """``local`` in each namespace, as expat reports it ("uri local", or "local" for none)."""
    return frozenset(f"{ns} {local}" if ns else local for ns in namespaces)


_RELATIONSHIP = _names(_RELS_NS, "Relationship")
_INSTR_TEXT = _names(_WORD_NS, "instrText")
_INSTR = _names(_WORD_NS, "instr")
_DDE_LINK = _names(_SHEET_NS, "ddeLink")
_FLD_CHAR = _names(_WORD_NS, "fldChar")
_FLD_CHAR_TYPE = _names(_WORD_NS, "fldCharType")
_WATCHED = _RELATIONSHIP | _INSTR_TEXT | _DDE_LINK | _FLD_CHAR | {_OCX}
_DEFAULT = _names(_TYPES_NS, "Default")
_OVERRIDE = _names(_TYPES_NS, "Override")
# Element and attribute names are never written with character references, and entities are
# refused, so in a UTF-8 part no element above can exist unless its local name is in the bytes.
# Where such a name can start a tag ("<" or a prefix's ":" before it, white space, "/" or ">"
# after) or be an attribute name (white space or ":" before it, "=" after).
_TRIGGER = re.compile(
    rb"(?<=[<:])(?:Relationship|instrText|ddeLink|fldChar|ocx)(?=[\s/>])|(?<=[\s:])instr(?=\s*=)"
)
# Elements handed to Python per package, at most: far more fields and relationships than a
# real document has, and a bound on the work a crafted one can cause. Past it the package
# cannot be checked, so it fails.
MAX_ELEMENTS = 500_000
_DECLARED_ENCODING = re.compile(rb"""^<\?xml[^>]*?encoding\s*=\s*["']([^"']*)["']""")
_PLAIN_ENCODINGS = frozenset({"utf-8", "utf8", "us-ascii", "ascii"})
# A DDE field: the word DDE or DDEAUTO at the start of the field code, or after white space
# or "{". Field codes are split across runs, so the text of all instrText elements is joined;
# a space stands for the start, and a match at the very end of the text seen so far waits for
# the next character.
_DDE = re.compile(r"[\s{]DDE(?:AUTO)?(?![A-Za-z0-9_])", re.IGNORECASE)
_CARRY = 16  # longer than any trigger or match


# Real relationship types are URIs of under a hundred characters; a longer one is refused
# rather than decoded, which bounds the memory decoding takes.
MAX_TYPE_LENGTH = 4096
_REL_ATTRS = frozenset({"Type", "TargetMode"})
_REL_ATTRS_LOWER = frozenset({"type", "targetmode"})


def _local_lower(key: str) -> str:
    """An attribute's local name (expat reports "uri local" for one in a namespace), lowercased."""
    return ascii_lower(key.rpartition(" ")[2])


def _relationship_type(value: str) -> str:
    """A relationship type as a URI is compared: trimmed, percent-decoded once, ASCII-lowercased,
    without a query or fragment, and without trailing slashes."""
    kind = ascii_lower(unquote(value.strip())).strip()
    for mark in "?#":
        kind = kind.partition(mark)[0]
    return kind.rstrip("/").strip()


class _Found(Exception):  # noqa: N818 - control flow: stop parsing at the first finding
    pass


class _Refused(Exception):  # noqa: N818
    pass


class _TooMany(Exception):  # noqa: N818
    pass


def _part_key(name: str) -> str:
    """A part name as readers compare them: percent-decoded, ASCII-lowercased, no leading /."""
    return ascii_lower(unquote(name)).lstrip("/")


def _plain_utf8(head: bytes) -> bool:
    """True if a part starting with ``head`` is UTF-8 (or ASCII) by expat's rules."""
    head = head.removeprefix(b"\xef\xbb\xbf")
    if head[:1] != b"<" or b"\0" in head[:4]:
        return False
    m = _DECLARED_ENCODING.match(head[:512])
    if head.startswith(b"<?xml") and m is None and b"encoding" in head[: head.find(b">") + 1]:
        return False  # a declaration this cannot read
    return m is None or ascii_lower(m[1].decode("latin-1").strip()) in _PLAIN_ENCODINGS


class _Scan:
    """Handlers for one part. Raise ``_Found`` with the reason at the first active item."""

    def __init__(
        self, parser: expat.XMLParserType, shown: str, content_types: bool, left: list[int]
    ) -> None:
        self.parser = parser
        self.left = left  # elements still allowed, shared by every part of the package
        self.shown = shown
        self.content_types = content_types
        self.instr_depth = 0
        # The last few characters of instrText seen so far in each open field (fldChar begin
        # to end), innermost last; the first holds instrText outside any field.
        self.fields = [""]
        # Offset of the end of the last name that matters in the bytes fed so far: an element
        # that starts after it cannot be one that matters, so the handler detaches itself there.
        self.watch_until = -1
        self.defaults: dict[str, str | None] = {}
        self.overrides: dict[str, str | None] = {}

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if self.parser.CurrentByteIndex > self.watch_until:
            self.parser.StartElementHandler = None
            return
        self.left[0] -= 1
        if self.left[0] < 0:
            raise _TooMany
        if name in _WATCHED:
            self._watched(name, attrs)
        if (
            attrs
            and not _INSTR.isdisjoint(attrs)
            and any(_DDE.search(" " + attrs[key]) for key in _INSTR.intersection(attrs))
        ):
            raise _Found(f"it has a DDE field ({self.shown})")

    def _watched(self, name: str, attrs: dict[str, str]) -> None:
        if name in _RELATIONSHIP:
            if any(
                key not in _REL_ATTRS and _local_lower(key) in _REL_ATTRS_LOWER for key in attrs
            ):
                raise _Found(
                    f"it has a relationship attribute that cannot be judged ({self.shown})"
                )
            if len(attrs.get("Type", "")) > MAX_TYPE_LENGTH:
                raise _Found(f"it has a relationship type too long to judge ({self.shown})")
            mode = ascii_lower(attrs.get("TargetMode", "").strip())
            kind = _relationship_type(attrs.get("Type", ""))
            if mode == "external" and kind.endswith(_REMOTE_TYPES):
                raise _Found(f"it loads a template or object from elsewhere ({self.shown})")
            if kind.endswith(_MACRO_TYPES):
                raise _Found(f"it has a macro project or macro sheet ({self.shown})")
            if kind.endswith(_CONTROL_TYPES):
                raise _Found(f"it has an ActiveX control ({self.shown})")
        elif name == _OCX:
            raise _Found(f"it has an ActiveX control ({self.shown})")
        elif name in _INSTR_TEXT:
            self.instr_depth += 1
            self.parser.CharacterDataHandler = self.text
            self.parser.EndElementHandler = self.end
        elif name in _DDE_LINK:
            raise _Found("it has a DDE link")
        elif name in _FLD_CHAR:
            kind = next((attrs[k] for k in _FLD_CHAR_TYPE.intersection(attrs)), "")
            if kind == "begin":
                self.fields.append("")
            elif kind == "end" and len(self.fields) > 1:
                self._finish_field(self.fields.pop())

    def start_types(self, name: str, attrs: dict[str, str]) -> None:
        """For ``[Content_Types].xml``: no macro type, and the map of content types."""
        if any(_MACRO_TYPE_WORDS.search(ascii_lower(v)) for v in attrs.values()):
            raise _Found("it declares a macro-enabled, VBA project or macro sheet content type")
        if any(_CONTROL_TYPE_WORDS.search(ascii_lower(v)) for v in attrs.values()):
            raise _Found("it declares an ActiveX content type")
        if name in _DEFAULT:
            self.defaults[ascii_lower(attrs.get("Extension", ""))] = attrs.get("ContentType")
        elif name in _OVERRIDE:
            self.overrides[_part_key(attrs.get("PartName", ""))] = attrs.get("ContentType")
        self.start(name, attrs)

    def end(self, name: str) -> None:
        if name in _INSTR_TEXT:
            self.instr_depth -= 1
            if self.instr_depth == 0:
                self.parser.CharacterDataHandler = None
                self.parser.EndElementHandler = None

    def text(self, data: str) -> None:
        """Field code text, joined within its field (Word splits it across runs); a space stands
        for the field's start, and a match at the very end waits for the next character."""
        joined = (self.fields[-1] or " ") + data
        if any(m.end() < len(joined) for m in _DDE.finditer(joined)):
            raise _Found(f"it has a DDE field ({self.shown})")
        self.fields[-1] = joined[-_CARRY:]

    def _finish_field(self, tail: str) -> None:
        if _DDE.search(tail):
            raise _Found(f"it has a DDE field ({self.shown})")

    def finish(self) -> None:
        for tail in self.fields:
            self._finish_field(tail)


def _refuse(*_: object) -> None:
    raise _Refused


def _feed_watching(
    parser: expat.XMLParserType, scan: _Scan, carry: bytes, chunk: bytes, base: int
) -> None:
    """Feed ``chunk`` (at offset ``base``), attaching the element handler at the "<" before each
    name that matters, so only elements from there to just past the name reach Python.

    A start tag holds no "<", so the tag holding a name starts at the last "<" before it; a tag
    that started in an earlier piece is not complete yet, so attaching now is in time."""
    seen = carry + chunk
    shift = base - len(carry)  # offset of seen[0]
    fed = base
    last_lt, searched = -1, 0  # each byte is searched for "<" once, however many names
    for m in _TRIGGER.finditer(seen):
        scan.left[0] -= 1
        if scan.left[0] < 0:
            raise _TooMany
        found = seen.rfind(b"<", searched, m.start())
        last_lt = found if found != -1 else last_lt
        searched = m.start()
        lt = last_lt + shift
        if lt > fed:
            parser.Parse(chunk[fed - base : lt - base], False)
            fed = lt
        scan.watch_until = max(scan.watch_until, m.end() + shift)
        parser.StartElementHandler = scan.start
    parser.Parse(chunk[fed - base :], False)


def _parse(
    zf: zipfile.ZipFile, e: zipfile.ZipInfo, shown: str, content_types: bool, left: list[int]
) -> _Scan:
    """Feed one part to a namespace-aware parser in pieces, at most its declared size.

    In a plain UTF-8 part the element handler runs only near the names that matter (element
    and attribute names are never written with character references, and entities are
    refused, so no element that matters exists unless its local name is in the bytes);
    otherwise it runs for every element. Raises ``_Found`` at the first active item."""
    parser = expat.ParserCreate(namespace_separator=" ")
    scan = _Scan(parser, shown, content_types, left)
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.buffer_text = True
    # Without reparse deferral (expat before 2.6) a large token fed in pieces is re-scanned on
    # every piece: such a parser gets the part in one piece instead.
    deferred = getattr(parser, "GetReparseDeferralEnabled", lambda: False)()
    piece = _PIECE if deferred else e.file_size + 1
    read, carry = 0, b""
    with zf.open(e) as f:
        while chunk := f.read(piece):
            if read + len(chunk) > e.file_size:
                raise _Refused
            # Splitting a piece needs reparse deferral too: without it, a comment full of
            # names would be re-scanned at every split.
            if content_types or not deferred or (read == 0 and not _plain_utf8(chunk)):
                scan.watch_until = e.file_size  # every element, from the start
                parser.StartElementHandler = scan.start_types if content_types else scan.start
            if scan.watch_until >= e.file_size:
                parser.Parse(chunk, False)
            else:
                _feed_watching(parser, scan, carry, chunk, read)
            carry = chunk[-_CARRY:]
            read += len(chunk)
    parser.Parse(b"", True)
    scan.finish()
    return scan


def _is_xml_type(content_type: str | None) -> bool:
    return content_type is not None and ascii_lower(content_type.split(";")[0].strip()).endswith(
        "xml"
    )


def ooxml_parts_active(zf: zipfile.ZipFile, entries: list[zipfile.ZipInfo]) -> str | None:
    """Why this Office package's XML parts make it active, or None.

    ``entries`` holds each entry under every name it goes by. The content types part is read
    first; then every part named ``.xml`` or ``.rels``, or given an XML content type, is
    parsed once. A part that cannot be parsed gives a reason too: it cannot be judged.
    """
    types = [e for e in entries if ascii_lower(e.filename) == "[content_types].xml"]
    defaults: dict[str, str | None] = {}
    overrides: dict[str, str | None] = {}
    left = [MAX_ELEMENTS]
    try:
        for e in types:
            scan = _parse(zf, e, "[Content_Types].xml", True, left)
            defaults.update(scan.defaults)
            overrides.update(scan.overrides)
        done = {e.header_offset for e in types}
        for e in entries:
            if e.header_offset in done:
                continue
            key = _part_key(e.filename)
            ext = split_ext(key)[1].lstrip(".")
            if not (
                key.endswith((".xml", ".rels"))
                or _is_xml_type(overrides.get(key))
                or (key not in overrides and _is_xml_type(defaults.get(ext)))
            ):
                continue
            done.add(e.header_offset)
            _parse(zf, e, repr(e.filename[:200]), False, left)
    except _Found as found:
        return str(found)
    except _TooMany:
        return f"it has more than {MAX_ELEMENTS:,} XML elements to check"
    except (_Refused, expat.ExpatError, ValueError, UnicodeError):
        return "an XML part cannot be read (not well-formed, or it declares a DTD or entities)"
    return None
