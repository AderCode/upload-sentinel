"""Content validation — OWASP File Upload Cheat Sheet §File Content Validation.

Looks inside the file beyond its magic bytes: archives (ZIPs found by their bytes under any
name, other archive formats refused), image headers and embedded code, SVG and HTML, and,
when turned on, CSV formulas, active content in documents and image rewriting.

OWASP Reference:
    "Images: rewrite them (e.g., through randomization), which removes embedded
    malicious content. ZIP files: not recommended, because they can hide many
    file types and attack vectors."

Pattern scans work on raw bytes with ASCII-only, case-insensitive matching so that the
result does not depend on a language's text decoding or locale rules (see spec/SPEC.md).
The opt-in active-content check reads PDFs and Office XML with parsers instead.
"""

from __future__ import annotations

import bisect
import functools
import io
import lzma
import re
import struct
import zipfile
import zlib
from typing import TYPE_CHECKING, NamedTuple

from upload_sentinel import _spec
from upload_sentinel.models import UploadInput, ValidationFinding, ValidationSeverity
from upload_sentinel.textutil import (
    ASCII_WHITESPACE,
    basename,
    entry_file_name,
    is_parent_part,
    type_ext,
)
from upload_sentinel.validators.active_content import (
    CFB_SIGNATURE,
    flat_odf_active_content,
    is_flat_odf,
    is_pdf,
    is_rtf,
    may_be_rtf,
    name_views,
    package_kind,
    read_entry,
    rtf_active_content,
    unicode_path_bytes,
    zip_active_content,
)
from upload_sentinel.validators.csv_formula import CSV_EXTENSIONS, formula_cells
from upload_sentinel.validators.extension import (
    DANGEROUS_EXTENSIONS,
    cut_at_separator,
    dangerous_inner_extensions,
    is_dangerous_name,
)
from upload_sentinel.validators.filename import quoted as _quoted
from upload_sentinel.validators.filename import unsafe_path_component
from upload_sentinel.validators.image_header import image_size
from upload_sentinel.validators.magic_bytes import SIGNATURES, signature_match
from upload_sentinel.validators.pdf_active import pdf_active_content, set_qpdf_limits
from upload_sentinel.validators.text_content import TEXT_EXTENSIONS, check_text, why_not_text

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

OWASP_REF = "File Content Validation"

_RULES = _spec.rules()
_LIMITS = _RULES["limits"]

# Maximum safe decompressed size for archives (100MB default)
MAX_DECOMPRESS_SIZE: int = _LIMITS["max_decompress_size"]
MAX_DECOMPRESS_RATIO: int = _LIMITS["max_decompress_ratio"]  # above this is suspicious (zip bomb)
MAX_IMAGE_PIXELS: int = _LIMITS["default_max_image_pixels"]  # width x height (ASVS 5.2.6)
MAX_ARCHIVE_ENTRIES: int = _LIMITS["max_archive_entries"]  # Max files in an archive
MAX_ARCHIVE_DEPTH: int = _LIMITS["max_archive_depth"]  # Levels of archives opened, outermost is 1

_ARCHIVE_EXTS = frozenset(_RULES["archive_extensions"])
_UNINSPECTED_EXTS = frozenset(_RULES["uninspected_archive_extensions"])
_ENTRY_SIGNATURE_EXEMPT = frozenset(_RULES["archive_entry_signature_exempt"]["extensions"])
_UNINSPECTED_SIGNATURES: list[tuple[str, list[tuple[int, bytes]]]] = [
    (str(sig["description"]), [(int(p["offset"]), bytes.fromhex(p["hex"])) for p in sig["parts"]])
    for sig in _RULES["uninspected_archive_signatures"]
]


# Bytes from the start of a file that the signatures above look at.
_SIGNATURE_SPAN = max(off + len(sig) for _, parts in _UNINSPECTED_SIGNATURES for off, sig in parts)
_READ_PIECE = 64 * 1024


def _peek_entry(
    zf: zipfile.ZipFile, e: zipfile.ZipInfo, as_text: bool = False
) -> tuple[bytes, bytes, str | None]:
    """The first ``_SIGNATURE_SPAN`` and last ``_EOCD_SEARCH`` bytes of an entry, and, if
    ``as_text``, why it is not plain text (None if it is), all in one pass over the entry in
    bounded pieces, so it is never held in memory whole."""
    head = b""
    tail = b""
    with zf.open(e) as f:

        def pieces() -> Iterator[bytes]:
            nonlocal head, tail
            while piece := f.read(_READ_PIECE):
                if len(head) < _SIGNATURE_SPAN:
                    head += piece[: _SIGNATURE_SPAN - len(head)]
                tail = (tail + piece)[-_EOCD_SEARCH:]
                yield piece

        read = pieces()
        why = why_not_text(read) if as_text else None
        for _ in read:  # the rest, for the tail
            pass
    return head, tail, why


def _entry_bytes_at(
    zf: zipfile.ZipFile, e: zipfile.ZipInfo, starts: list[int], n: int
) -> list[bytes]:
    """``n`` bytes of an entry's data from each of ``starts``, in one pass over the entry read
    in bounded pieces, so it is never held in memory whole and never decompressed twice."""
    if not starts:
        return []
    want = sorted(set(starts))
    got = dict.fromkeys(want, b"")
    last = want[-1] + n
    pos = 0
    with zf.open(e) as f:
        while pos < last and (piece := f.read(_READ_PIECE)):
            end = pos + len(piece)
            # Only the starts whose n bytes overlap this piece.
            for s in want[bisect.bisect_left(want, pos - n + 1) : bisect.bisect_left(want, end)]:
                lo, hi = max(s, pos), min(s + n, end)
                got[s] += piece[lo - pos : hi - pos]
            pos = end
    return [got[s] for s in starts]


def _is_arj(data: bytes) -> bool:
    """An ARJ archive: 60 EA, a basic header of 1 to 2600 bytes, and that header's CRC-32."""
    if data[:2] != b"\x60\xea" or len(data) < 4:
        return False
    (size,) = struct.unpack_from("<H", data, 2)
    if not 1 <= size <= 2600 or len(data) < 8 + size:
        return False
    (stored_crc,) = struct.unpack_from("<I", data, 4 + size)
    return zlib.crc32(data[4 : 4 + size]) == int(stored_crc)


# Dictionary sizes xz accepts when it decides by itself whether a file is .lzma: 2^n or
# 2^n + 2^(n-1). tar's --lzma goes through that decision, so so does this check.
_LZMA_DICT_SIZES = frozenset(
    size for n in range(12, 32) for size in (1 << n, (1 << n) + (1 << (n - 1)))
)


_LZMA_TRIAL_INPUT = 1 << 16
_LZMA_TRIAL_OUTPUT = 256
# The trial decode uses a dictionary of at most this size, whatever the header declares: the
# first 256 bytes of output can only refer back into themselves, so a larger dictionary
# would decode them the same and only cost memory.
_LZMA_TRIAL_DICT = 8 << 20
_LZMA_ZERO_START_OUTPUT = 1 << 20  # how far a stream with a zero start code is decoded


def _is_lzma_alone(data: bytes) -> bool:
    """A raw LZMA (.lzma) stream: a properties byte below 225 with lc + lp at most 4, an
    uncompressed size that is unknown or at most 256 GiB, and a first data byte of 0 (the
    range coder starts with it), and a dictionary size of at least 4 KiB. An empty stream counts
    if its dictionary size is one xz recognises (2^n or 2^n + 2^(n-1)); any other counts if
    decoding its first 64 KiB gives 256 bytes (or all of a smaller declared size), or a whole
    non-empty stream, without error; with a zero range-coder start code, a byte that differs
    from the rest must come within the first 1 MiB of output, else the header decides. Data
    that ends before the trial decides counts by its header, as above.
    The trial never reserves a dictionary over 8 MiB."""
    if len(data) < 14 or data[0] >= 225 or data[13] != 0:
        return False
    lc, lp = data[0] % 9, data[0] // 9 % 5
    if lc + lp > 4:
        return False
    dict_size, usize = struct.unpack_from("<IQ", data, 1)
    if not (usize == 2**64 - 1 or usize <= 1 << 38):
        return False
    if dict_size < 4096:
        return False
    if usize == 0:  # an empty stream: only its header says what it is
        return dict_size in _LZMA_DICT_SIZES
    # Decode the stream body as raw LZMA1 with a small dictionary (see _LZMA_TRIAL_DICT), never
    # reserving the declared one. With a known size, a decoder stops after that many bytes.
    want = _LZMA_TRIAL_OUTPUT if usize == 2**64 - 1 else min(_LZMA_TRIAL_OUTPUT, usize)
    lzma1 = {
        "id": lzma.FILTER_LZMA1,
        "dict_size": min(dict_size, _LZMA_TRIAL_DICT),
        "lc": lc,
        "lp": lp,
        "pb": data[0] // 45,
    }
    body = data[13:_LZMA_TRIAL_INPUT]
    try:
        decoder = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[lzma1])
        out = decoder.decompress(body, want)
    except MemoryError:
        return True
    except lzma.LZMAError:
        return False
    if len(out) < want and not decoder.eof:
        # The data ran out before the trial could decide (a short or cut-off stream): the
        # header decides, as xz decides for the sizes it recognises.
        return len(body) < _LZMA_TRIAL_INPUT - 13 and dict_size in _LZMA_DICT_SIZES
    if data[14:18] == b"\0\0\0\0" and len(set(out)) <= 1:
        # A zero start code turns zeros into one repeated byte, which proves nothing; a real
        # stream may start with a long run too. Decode further (bounded) for a byte that
        # differs; if none comes, the header decides.
        try:
            more = decoder.decompress(b"", _LZMA_ZERO_START_OUTPUT)
        except lzma.LZMAError:
            return False
        if len(set(out + more)) <= 1:
            return dict_size in _LZMA_DICT_SIZES
    return len(out) > 0


_OCTAL_DIGITS = frozenset(b"01234567")


def _tar_number(field: bytes) -> int | None:
    """A tar header number as tar readers take it: base-256 if the first byte is 0x80 or 0xFF,
    else octal digits after any leading spaces, ending at the first NUL or space (anything
    after that is ignored), or None if what is there is not octal."""
    if field[:1] in (b"\x80", b"\xff"):
        value = int.from_bytes(field[1:], "big")
        return value - (1 << (8 * len(field) - 8)) if field[:1] == b"\xff" else value
    digits = field.lstrip(b" ")
    for stop in (b"\0", b" "):
        cut = digits.find(stop)
        if cut != -1:
            digits = digits[:cut]
    if not digits or any(c not in _OCTAL_DIGITS for c in digits):
        return None
    return int(digits, 8)


def _is_tar_header(block: bytes) -> bool:
    """A tar header of any format: a 512-byte block whose checksum field (bytes 148-155, read
    as tar readers read numbers) equals the sum of the block with that field counted as
    spaces, as unsigned or as signed bytes. Readers accept almost anything in the other
    fields, so the checksum alone decides."""
    if len(block) < 512:
        return False
    stored = _tar_number(block[148:156])
    if stored is None:
        return False
    header = block[:148] + b" " * 8 + block[156:512]
    unsigned = sum(header)
    signed = unsigned - 256 * sum(1 for b in header if b > 127)
    return stored in (unsigned, signed)


def _is_tar(data: bytes) -> bool:
    """A tar header at any 512-byte boundary in the first 8 KB: GNU tar skips blocks that are
    not headers and extracts from the first one that is."""
    return any(_is_tar_header(data[at : at + 512]) for at in range(0, min(len(data), 8192), 512))


_CPIO_TYPES = frozenset(t << 12 for t in (0o01, 0o02, 0o04, 0o06, 0o10, 0o12, 0o14))


_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


def _is_ascii_cpio(data: bytes) -> bool:
    """A cpio archive in an ASCII format: 070701 or 070702 then 104 hex digits (new format),
    or 070707 then 70 octal digits (old format). Text that only starts with the magic is not."""
    if data[:6] in (b"070701", b"070702"):
        return len(data) >= 110 and all(c in _HEX_DIGITS for c in data[6:110])
    if data[:6] == b"070707":
        return len(data) >= 76 and all(c in _OCTAL_DIGITS for c in data[6:76])
    return False


def _is_binary_cpio(data: bytes) -> bool:
    """An old binary cpio archive in either byte order: magic 070707, a file type in the mode,
    and a NUL-terminated name of the declared length right after the 26-byte header."""
    for order in "<>":
        if len(data) < 28 or struct.unpack_from(order + "H", data)[0] != 0o070707:
            continue
        mode = struct.unpack_from(order + "H", data, 6)[0]
        namesize = struct.unpack_from(order + "H", data, 20)[0]
        name = data[26 : 26 + namesize]
        if (
            mode & 0o170000 in _CPIO_TYPES
            and 2 <= namesize <= 1024
            and len(name) == namesize
            and name.find(b"\0") == namesize - 1
        ):
            return True
    return False


_PDF_TAIL_WINDOW = 1024
_STARTXREF = re.compile(rb"[\x00\t\n\f\r ]*+([0-9]++)")
_XREF_START = re.compile(
    rb"[\x00\t\n\f\r ]{0,64}+(?:xref|[0-9]{1,10}[\x00\t\n\f\r ]++[0-9]{1,5}[\x00\t\n\f\r ]++obj)"
)


def _pdf_reader_finds_xref(data: bytes) -> bool:
    """Whether a PDF reader would find cross-reference data in ``data``: the last ``startxref``
    in its last 1024 bytes gives an offset at which ``xref`` or an object header starts,
    counted from the start of the data or (as readers also do) from the ``%PDF-`` header."""
    tail_at = max(0, len(data) - _PDF_TAIL_WINDOW)
    at = data.rfind(b"startxref", tail_at)
    m = _STARTXREF.match(data, at + len(b"startxref")) if at != -1 else None
    if m is None:
        return False
    # The whole run of digits, as a reader reads it; leading zeros do not change the value,
    # and a number this long is past the end of any data.
    digits = m[1].lstrip(b"0")
    if len(digits) > 20:
        return False
    offset = int(digits or b"0")
    header = data.find(b"%PDF-", 0, 1024)
    return any(
        _XREF_START.match(data, base + offset) is not None
        for base in {0, max(header, 0)}
        if base + offset < len(data)
    )


def _document_kinds(data: bytes, ext: str) -> list[str]:
    """The kinds of document ``data`` reads as, by its name or its bytes. A ZIP whose first
    stored entry is a PDF has the PDF header near its start, so for a ZIP not named ``.pdf``
    the bytes make it a PDF too only if a PDF reader would find cross-reference data in it."""
    zipped = looks_like_zip(data)
    pdf = is_pdf(data, ext) and (ext == ".pdf" or not zipped or _pdf_reader_finds_xref(data))
    found = (
        ("PDF", pdf),
        ("legacy Office (OLE)", data[:8] == CFB_SIGNATURE),
        ("RTF", is_rtf(data, ext)),
        ("ZIP", zipped),
        ("flat OpenDocument", is_flat_odf(data, ext)),
    )
    return [kind for kind, hit in found if hit]


def uninspected_archive_format(data: bytes) -> str | None:
    """Name of an archive format nothing here parses, recognised by its bytes, or None."""
    for description, parts in _UNINSPECTED_SIGNATURES:
        if all(data[off : off + len(sig)] == sig for off, sig in parts):
            return description
    if _is_arj(data):
        return "ARJ"
    if _is_lzma_alone(data):
        return "LZMA"
    if _is_tar(data):
        return "tar"
    if _is_ascii_cpio(data):
        return "cpio"
    if _is_binary_cpio(data):
        return "cpio, old binary format"
    return None


_IMAGE_EXTS = frozenset(_RULES["image_extensions"])
_SVG_EXTS = frozenset(_RULES["svg_extensions"])
_HTML_EXTS = frozenset(_RULES["html_extensions"])

_IMAGE_PATTERNS = [
    (p["pattern"].encode("ascii"), p["description"]) for p in _RULES["image_embedded_patterns"]
]
_SVG_THREATS = [(p["pattern"].encode("ascii"), p["description"]) for p in _RULES["svg_threats"]]

# href / xlink:href in SVG. Only in-document fragment refs ("#id") are harmless. The
# whitespace class is spelled out so every regex dialect agrees on it.
_WS = re.escape(ASCII_WHITESPACE).encode("ascii")
# The value is read in a look-ahead, so the search resumes right after "=": every "href=" is
# checked, even one inside another quoted value (a decoy quote cannot swallow the real one).
_SVG_HREF_RE = re.compile(
    rb"(?:xlink:)?href[" + _WS + rb"]*=[" + _WS + rb"]*(?=[\"']([^\"']*)[\"'])"
)
# An animation that changes an href, and the values it can set.
_SVG_ANIMATES_HREF_RE = re.compile(
    rb"attributename[" + _WS + rb"]*=[" + _WS + rb"]*[\"'][ ]*(?:xlink:)?href[ ]*[\"']"
)
_SVG_ANIMATION_VALUE_RE = re.compile(
    rb"(?<![a-z0-9_.:-])(?:to|from|by|values)["
    + _WS
    + rb"]*=["
    + _WS
    + rb"]*(?=[\"']([^\"']*)[\"'])"
)

# An element that runs script or embeds another document, under any namespace prefix (any
# bytes but white space, "<", ">", "/", "=", quotes and ":", non-ASCII included).
_SVG_ACTIVE_RE = re.compile(
    rb"<(?:[^"
    + _WS
    + rb"<>/=\"':]+:)?("
    + b"|".join(re.escape(e.encode("ascii")) for e in _RULES["svg_active_elements"])
    + rb")(?=["
    + _WS
    + rb"/>]|$)"
)
# Runs of the characters an attribute name can hold, and what may come before one.
_SVG_EVENT_RUN_RE = re.compile(
    rb"(?<![a-z0-9_.:-])(?=[a-z0-9_.:-]*?on)[a-z0-9_.:-]++(?=[" + _WS + rb"]*+=)"
)
_SVG_NAME_START = frozenset(ASCII_WHITESPACE.encode("ascii") + b"/\"'")
# Numeric character references (";" optional, as HTML parsers accept), decoded before URL checks.
_CHAR_REF_RE = re.compile(rb"&#(x[0-9a-f]+|[0-9]+);?")
# Markup declarations, which only an internal DTD subset holds: they can give elements default
# attributes (an event handler) and define entities.
_SVG_DECLARATION_RE = re.compile(rb"<!(?:entity|attlist|element|notation)")


def _has_internal_subset(lowered: bytes) -> bool:
    """True if a document type declaration has an internal subset ("[" before its ">").

    Each "<!doctype" is judged by the next ">" and "["; every later one before that ">" has
    the same answer, so the search resumes after it and the time stays linear."""
    i = lowered.find(b"<!doctype")
    while i != -1:
        end = lowered.find(b">", i)
        bracket = lowered.find(b"[", i, end if end != -1 else len(lowered))
        if bracket != -1:
            return True
        if end == -1:
            return False
        i = lowered.find(b"<!doctype", end)
    return False


# XML defines only these five named references; any other is an error to an XML parser and a
# character to an HTML one (&colon;), and a document type's public identifier can make a
# browser load HTML's set, so the scan cannot tell what it means.
_SVG_NAMED_REF_RE = re.compile(rb"&(?!(?:amp|lt|gt|quot|apos);)[a-z]")
_XML_DECL_ENCODING_RE = re.compile(
    rb"<\?xml[^>]*?encoding[" + _WS + rb"]*=[" + _WS + rb"]*[\"']([^\"']*)[\"']"
)


def _has_svg_event_handler(lowered: bytes) -> bool:
    """True if an event handler attribute is present: "on" plus a name, started where an
    attribute can start (after whitespace, "/", a quote, or a namespace ":"), with optional
    whitespace before "=".

    Looks only at whole runs of name characters that contain "on" and are followed by "=":
    each run is matched once from its start (the look-behind refuses a start inside a run), so
    the time is linear. A plain regular expression for this backtracks quadratically on runs
    like ":ona:ona...". Within a run, "on" counts after the run's start or after a ":".
    """
    for run in _SVG_EVENT_RUN_RE.finditer(lowered):
        name = run.group()
        start = run.start()
        if (
            start > 0
            and lowered[start - 1] in _SVG_NAME_START
            and name[:2] == b"on"
            and name[2:3].isalpha()
        ):
            return True
        i = name.find(b":on")
        while i != -1:
            if name[i + 3 : i + 4].isalpha():
                return True
            i = name.find(b":on", i + 1)
    return False


def _find_xml_decl_encoding(lowered: bytes) -> bytes | None:
    """The encoding an XML declaration names, as ``_XML_DECL_ENCODING_RE.search`` finds it.

    Tries each "<?xml" in turn, but skips to the next ">" when one fails: a later start before
    that ">" reaches nothing the failed one did not, so the time stays linear.
    """
    i = lowered.find(b"<?xml")
    while i != -1:
        m = _XML_DECL_ENCODING_RE.match(lowered, i)
        if m:
            return m.group(1)
        end = lowered.find(b">", i)
        if end == -1:
            return None
        i = lowered.find(b"<?xml", end)
    return None


_SVG_ENCODINGS = frozenset(e.encode("ascii") for e in _RULES["svg_allowed_encodings"])


def _char_ref_code(ref: bytes) -> int | None:
    """The code point a numeric reference names (``x41`` or ``65``), or None if it is above
    the ASCII range by its length alone. Leading zeros are allowed, any number of them, and a
    long number is never converted (Python refuses very long ones)."""
    hex_ref = ref.startswith(b"x")
    digits = (ref[1:] if hex_ref else ref).lstrip(b"0") or b"0"
    if len(digits) > 8:
        return None
    return int(digits, 16 if hex_ref else 10)


def _decode_char_refs(lowered: bytes) -> bytes:
    """Replace ASCII numeric character references with their byte, lowercased; drop the tab,
    newline and carriage return that URL parsers ignore. Other references stay as they are."""
    if b"&#" not in lowered:
        return lowered.translate(None, b"\t\n\r")
    # Remember the first few distinct references: a file can repeat the same few millions of
    # times, and a bounded memo keeps a file of millions of different ones from costing memory.
    memo: dict[bytes, bytes] = {}

    def one(m: re.Match[bytes]) -> bytes:
        ref = m[1]
        out = memo.get(ref)
        if out is None:
            code = _char_ref_code(ref)
            out = bytes([code]).lower() if code is not None and code < 128 else b""
            if len(memo) < 1024:
                memo[ref] = out
        return out or m[0]

    return _CHAR_REF_RE.sub(one, lowered).translate(None, b"\t\n\r")


_EOCD_SIGNATURE = b"PK\x05\x06"
_EOCD_SIZE = 22


def _is_canonical_zip(data: bytes, zf: zipfile.ZipFile, entries: list[zipfile.ZipInfo]) -> bool:
    """True if the end record is the last thing in the data, confirms what was parsed, and the
    entries start at offset 0.

    The last end-of-central-directory record must be followed by exactly its declared comment.
    Python corrects for data before the archive (its "concat"), so the directory offset the end
    record *declares* must equal where the directory was really found, the declared entry
    counts must equal the parsed entries, and there must be one disk; otherwise a reader that
    trusts the declared values reads a different directory. When a field holds its ZIP64
    marker, the ZIP64 end record (found through its locator, right before the end record) must
    pass the same comparisons, and every end record field must be its marker or equal the
    ZIP64 value. The first entry (after the reader's
    correction) must sit at offset 0; an archive with no entries must be just its end record
    plus comment.
    """
    eocd = data.rfind(_EOCD_SIGNATURE)
    if eocd < 0 or eocd + _EOCD_SIZE > len(data):
        return False
    disk, cd_disk, on_disk, total, _size_cd, offset_cd, comment_length = struct.unpack(
        "<4H2LH", data[eocd + 4 : eocd + _EOCD_SIZE]
    )
    if eocd + _EOCD_SIZE + comment_length != len(data):
        return False
    if _ZIP64_MARKER not in (offset_cd, _size_cd) and 0xFFFF not in (disk, cd_disk, on_disk, total):
        if (disk, cd_disk) != (0, 0) or on_disk != total or total != len(entries):
            return False
        if offset_cd != zf.start_dir:
            return False
    else:
        z64 = _zip64_end_record(data, eocd)
        if z64 is None:
            return False
        disk64, cd_disk64, on_disk64, total64, size_cd64, offset_cd64 = z64
        if (disk64, cd_disk64) != (0, 0) or on_disk64 != total64 or total64 != len(entries):
            return False
        if offset_cd64 != zf.start_dir:
            return False
        pairs = [
            (disk, disk64, 0xFFFF),
            (cd_disk, cd_disk64, 0xFFFF),
            (on_disk, on_disk64, 0xFFFF),
            (total, total64, 0xFFFF),
            (_size_cd, size_cd64, _ZIP64_MARKER),
            (offset_cd, offset_cd64, _ZIP64_MARKER),
        ]
        if any(value not in (marker, value64) for value, value64, marker in pairs):
            return False
    if entries:
        return min(e.header_offset for e in entries) == 0
    return eocd == 0


_ZIP64_LOCATOR = b"PK\x06\x07"
_ZIP64_RECORD = b"PK\x06\x06"
_ZIP64_RECORD_SIZE = 56  # with no extensible data: what a reader finds right before the locator


def _zip64_end_record(data: bytes, eocd: int) -> tuple[int, int, int, int, int, int] | None:
    """(disk, directory disk, entries on disk, entries, directory size, directory offset) from
    the ZIP64 end record, or None unless its locator sits right before the end record, names
    one disk, and points at a record right before itself with no extensible data."""
    loc = eocd - 20
    if loc < _ZIP64_RECORD_SIZE or data[loc : loc + 4] != _ZIP64_LOCATOR:
        return None
    loc_disk, rec_offset, disks = struct.unpack_from("<IQI", data, loc + 4)
    rec = loc - _ZIP64_RECORD_SIZE
    if (loc_disk, disks, rec_offset) != (0, 1, rec) or data[rec : rec + 4] != _ZIP64_RECORD:
        return None
    size, _made, _need, disk, cd_disk, on_disk, total, size_cd, offset_cd = struct.unpack_from(
        "<QHHIIQQQQ", data, rec + 4
    )
    if size != _ZIP64_RECORD_SIZE - 12:
        return None
    return disk, cd_disk, on_disk, total, size_cd, offset_cd


_LOCAL_SIGNATURE = b"PK\x03\x04"
_LOCAL_HEADER_SIZE = 30
_DATA_DESCRIPTOR_SIZES = (12, 16, 20, 24)  # with/without the PK\x07\x08 signature, 32/64-bit
_FLAGS_THAT_MATTER = 0x1 | 0x8 | 0x20 | 0x40 | 0x800  # local and directory must agree on these
# Entries no reader here can open: encrypted (0), patched data (5), strong encryption (6), and a
# directory marked encrypted (13). Refused before anything reads an entry, whatever the sizes.
_UNREADABLE_FLAGS = 0x1 | 0x20 | 0x40 | 0x2000
_ZIP64_MARKER = 0xFFFFFFFF


def _local_header_matches(data: bytes, e: zipfile.ZipInfo) -> bool:
    """True if the local header at the entry's offset says what the central directory says."""
    off = e.header_offset
    if data[off : off + 4] != _LOCAL_SIGNATURE or off + _LOCAL_HEADER_SIZE > len(data):
        return False
    flags, method = struct.unpack("<HH", data[off + 6 : off + 10])
    crc, csize, usize, nlen, elen = struct.unpack("<IIIHH", data[off + 14 : off + 30])
    if (flags ^ e.flag_bits) & _FLAGS_THAT_MATTER or method != e.compress_type:
        return False
    name_end = off + _LOCAL_HEADER_SIZE + nlen
    encoding = "utf-8" if e.flag_bits & 0x800 else "cp437"
    if data[off + _LOCAL_HEADER_SIZE : name_end] != e.orig_filename.encode(encoding):
        return False
    # Readers that walk local headers take a Unicode Path name from there, the others from
    # the central directory: both must give the entry the same names.
    if unicode_path_bytes(data[name_end : name_end + elen]) != unicode_path_bytes(e.extra):
        return False
    if e.flag_bits & 0x8:  # sizes follow the data, in a descriptor: the local ones are 0 or equal
        return all(
            local in (0, _ZIP64_MARKER, value)
            for local, value in ((crc, e.CRC), (csize, e.compress_size), (usize, e.file_size))
        )
    if crc != e.CRC:
        return False
    want = [("usize", usize, e.file_size), ("csize", csize, e.compress_size)]
    zip64_values = [v for _, local, v in want if local == _ZIP64_MARKER]
    for _, local, value in want:
        if local != _ZIP64_MARKER and local != value:
            return False
    if not zip64_values:
        return True
    # sizes that did not fit 32 bits live in the local ZIP64 extra field, usize first
    extra = data[name_end : name_end + elen]
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack("<HH", extra[pos : pos + 4])
        if tag == 1:
            payload = extra[pos + 4 : pos + 4 + size]
            if len(payload) < 8 * len(zip64_values):
                return False
            found = list(struct.unpack(f"<{len(zip64_values)}Q", payload[: 8 * len(zip64_values)]))
            return found == zip64_values
        pos += 4 + size
    return False


def _entries_are_contiguous(
    data: bytes, zf: zipfile.ZipFile, entries: list[zipfile.ZipInfo]
) -> bool:
    """True if the entries tile the data from offset 0 to the central directory with no gaps.

    A streaming reader walks local headers in file order, so a local header the central
    directory does not list, a gap that hides one, or a header that disagrees with the
    directory would show it an archive different from the one every check here inspected.
    """
    ordered = sorted(entries, key=lambda e: e.header_offset)
    for i, e in enumerate(ordered):
        start = e.header_offset
        following = ordered[i + 1].header_offset if i + 1 < len(ordered) else zf.start_dir
        if i == 0 and start != 0:
            return False
        if not _local_header_matches(data, e):
            return False
        nlen, elen = struct.unpack("<HH", data[start + 26 : start + 30])
        end = start + _LOCAL_HEADER_SIZE + nlen + elen + e.compress_size
        gap = following - end
        if e.flag_bits & 0x8:
            if gap not in _DATA_DESCRIPTOR_SIZES:
                return False
        elif gap != 0:
            return False
    return True


_INFLATE_CHUNK = 64 * 1024
_READABLE_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
_DESCRIPTOR_SIGNATURE = b"PK\x07\x08"


def _entries_hold_what_they_declare(
    data: bytes,
    zf: zipfile.ZipFile,
    entries: list[zipfile.ZipInfo],
    max_total: int,
    max_ratio: int,
) -> bool:
    """True if every entry's data really is what the directory declares.

    Each entry is decompressed (stored or deflate only), with input fed in small pieces and
    output capped at the declared size: the data must end exactly where the directory says,
    give exactly the declared size and CRC, and an entry that uses a data descriptor must be
    followed by a descriptor repeating those values (and be deflated). Encrypted entries and
    other compression methods cannot be checked, so they fail. The check is skipped when the
    declared sizes already break the archive limits (total size or ratio): the size findings
    fail those archives anyway, and skipping keeps the work bounded by the limits.
    """
    ordered = sorted(entries, key=lambda e: e.header_offset)
    declared = sum(e.file_size for e in entries)
    if declared > max_total or declared > max_ratio * len(data):
        return True
    for i, e in enumerate(ordered):
        following = ordered[i + 1].header_offset if i + 1 < len(ordered) else zf.start_dir
        if e.flag_bits & 0x1:
            return False
        # A streaming reader finds the end of descriptor data by inflating it, which a stored
        # entry does not allow: where it ends is then a guess, so it is refused.
        if e.flag_bits & 0x8 and e.compress_type != zipfile.ZIP_DEFLATED:
            return False
        start = e.header_offset
        nlen, elen = struct.unpack("<HH", data[start + 26 : start + 30])
        body = start + _LOCAL_HEADER_SIZE + nlen + elen
        end = body + e.compress_size
        stream = memoryview(data)[body:end]
        if e.compress_type == zipfile.ZIP_STORED:
            if len(stream) != e.file_size or zlib.crc32(stream) != e.CRC:
                return False
        elif e.compress_type != zipfile.ZIP_DEFLATED or not _inflates_exactly(stream, e):
            return False
        if e.flag_bits & 0x8 and not _descriptor_follows(data, end, e, following - end):
            return False
    return True


def _inflates_exactly(stream: memoryview, e: zipfile.ZipInfo) -> bool:
    """True if `stream` is one complete raw deflate stream (nothing before its end is left over
    and nothing follows it) of exactly the entry's declared size and CRC."""
    inflater = zlib.decompressobj(-15)
    fed, produced, crc = 0, 0, 0
    tail: bytes | memoryview = b""
    try:
        while not inflater.eof:
            if not tail:
                tail = stream[fed : fed + _INFLATE_CHUNK]
                fed += len(tail)
            piece = inflater.decompress(tail, _INFLATE_CHUNK)
            tail = inflater.unconsumed_tail
            produced += len(piece)
            if produced > e.file_size:
                return False
            crc = zlib.crc32(piece, crc)
            # a full piece may mean more output is waiting even when all input was consumed
            if not tail and fed >= len(stream) and len(piece) < _INFLATE_CHUNK:
                break
    except zlib.error:
        return False
    if not inflater.eof or inflater.unused_data or fed < len(stream):
        return False
    return produced == e.file_size and crc == e.CRC


def _descriptor_follows(data: bytes, end: int, e: zipfile.ZipInfo, width: int) -> bool:
    """True if the `width` bytes after the data are a descriptor repeating the directory's
    values. The width says the layout: 12 or 20 bytes have no signature, 16 or 24 have
    ``PK\\x07\\x08``, and 20 or 24 carry 64-bit sizes."""
    if width not in _DATA_DESCRIPTOR_SIZES:
        return False
    nxt = end + width
    if nxt > len(data):
        return False
    block = data[end:nxt]
    signed = width in (16, 24)
    if signed:
        if block[:4] != _DESCRIPTOR_SIGNATURE:
            return False
        block = block[4:]
    wide = width in (20, 24)
    fmt = "<LQQ" if wide else "<LLL"
    if len(block) != struct.calcsize(fmt):
        return False
    crc, csize, usize = struct.unpack(fmt, block)
    return (crc, csize, usize) == (e.CRC, e.compress_size, e.file_size)


_S_IFMT = 0o170000
_S_IFLNK = 0o120000


_ASI_UNIX = 0x756E  # Info-ZIP "ASi Unix": CRC, mode, link size, uid, gid, link target
_PKWARE_UNIX = 0x000D  # PKWARE Unix: atime, mtime, uid, gid, then a link target if any
_REPARSE_POINT = 0x400  # Windows FILE_ATTRIBUTE_REPARSE_POINT, in the low bits


def _extra_blocks(extra: bytes) -> list[tuple[int, bytes]] | None:
    """The (id, data) blocks of a ZIP extra field, or None if they do not fill it exactly."""
    blocks, i = [], 0
    while i < len(extra):
        if i + 4 > len(extra):
            return None
        kind, size = struct.unpack_from("<HH", extra, i)
        if i + 4 + size > len(extra):
            return None
        blocks.append((kind, extra[i + 4 : i + 4 + size]))
        i += 4 + size
    return blocks


def _extra_says_link(extra: bytes) -> bool:
    """True if an extra field marks the entry as a link, or cannot be read (fail closed)."""
    blocks = _extra_blocks(extra)
    if blocks is None:
        return True
    for kind, body in blocks:
        if kind == _ASI_UNIX:
            if len(body) < 14:
                return True
            mode, link_size = struct.unpack_from("<HI", body, 4)
            if mode & _S_IFMT == _S_IFLNK or link_size or len(body) > 14:
                return True
        elif kind == _PKWARE_UNIX and len(body) > 12:
            return True
    return False


def _local_extra(data: bytes, info: zipfile.ZipInfo) -> bytes:
    start = info.header_offset
    name_len, extra_len = struct.unpack_from("<HH", data, start + 26)
    return data[start + 30 + name_len : start + 30 + name_len + extra_len]


def _is_symlink_entry(info: zipfile.ZipInfo, data: bytes) -> bool:
    """True if anything an extractor might read says this entry is a link: the Unix mode (the
    high 16 bits of external_attr), the Windows reparse-point attribute, or a link in the ASi
    or PKWARE Unix extra field, in the central directory or the entry's local header.

    The "created by" system byte is ignored on purpose: an extractor that trusts any of these
    would create the link whatever that byte says.
    """
    return (
        (info.external_attr >> 16) & _S_IFMT == _S_IFLNK
        or bool(info.external_attr & _REPARSE_POINT)
        or _extra_says_link(info.extra)
        or _extra_says_link(_local_extra(data, info))
    )


def check_pixel_limit(value: object) -> int:
    """A pixel limit: a whole number from 1 to 2**63 - 1 (``True`` is not a number here)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2**63 - 1:
        raise ValueError("max_image_pixels must be a whole number of pixels, at least 1")
    return value


def _entry_label(e: zipfile.ZipInfo) -> str:
    """How findings name an entry: its stored name, then any other name it goes by."""
    stored = e.orig_filename.replace("\\", "/")
    others = [v.filename for v in name_views([e]) if v.filename.replace("\\", "/") != stored]
    if not others:
        return _quoted(e.orig_filename)
    return f"{_quoted(e.orig_filename)} (Unicode Path name: {', '.join(map(_quoted, others))})"


def _shown(found: list[tuple[str, zipfile.ZipInfo]], limit: int = 5) -> list[str]:
    """Labels of the first ``limit`` of ``(prefix, entry)`` pairs, built only for those."""
    return [prefix + _entry_label(e) for prefix, e in found[:limit]]


def _is_unsafe_entry(name: str) -> bool:
    """True if an archive entry name could extract outside the target directory.

    Only a parent-folder path *component* counts (``..``, or any other made only of dots and
    spaces with at least two dots, see ``is_parent_part``; "a..b.txt" is fine), plus absolute
    paths and Windows drive-letter paths. Both separators are considered.
    """
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[a-zA-Z]:", normalized):
        return True
    return any(is_parent_part(part) for part in normalized.split("/"))


def _fail(
    check: str, severity: ValidationSeverity, message: str, details: str | None = None
) -> ValidationFinding:
    return ValidationFinding(
        check=check,
        severity=severity,
        message=message,
        owasp_reference=OWASP_REF,
        passed=False,
        details=details,
    )


# A ZIP reader finds the end record by searching back from the end of the file, at most
# 22 bytes of record plus a 65,535-byte comment.
_EOCD = b"PK\x05\x06"
_CENTRAL_HEADER = b"PK\x01\x02"
_EOCD_SEARCH = 22 + 0xFFFF
_MAX_END_RECORDS = 64


def check_limit(name: str, value: object) -> int:
    """A limit must be a whole number of at least 1 (not a bool); returns it."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a whole number, at least 1")
    return value


def looks_like_zip(data: bytes) -> bool:
    """True if a ZIP reader could open ``data``, whatever the file is named.

    Either it starts with a local file header, or an end-of-central-directory record sits
    where readers look for one (the last 65,557 bytes) and looks real: see
    ``_has_zip_end_record``.
    """
    return data[:4] == b"PK\x03\x04" or _has_zip_end_record(data)


def _has_zip_end_record(
    data: bytes, read_at: Callable[[list[int], int], list[bytes]] | None = None, total: int = 0
) -> bool:
    """True if an end record sits where readers look for one and looks real.

    A record looks real if both disk numbers are 0 or 0xFFFF, or if it leads to its central
    directory the way readers find it: a ``PK\x01\x02`` header at the record's position minus
    the directory size (data may be prepended) or at the directory offset it declares, or a
    ZIP64 locator just before it. A signature in random bytes passes neither test by chance.
    The disk numbers are not trusted on their own: lenient readers ignore them.

    ``data`` may be just the last ``_EOCD_SEARCH`` bytes of something ``total`` bytes long;
    ``read_at(starts, n)`` then returns ``n`` bytes of the whole from each of ``starts``. It is
    asked once, for every place (by size or by declared offset) that lies before ``data``, so a
    tail full of such records costs one pass over the whole rather than one per record.
    """
    start = max(0, len(data) - _EOCD_SEARCH)
    # Judging each record costs Python work: past a few dozen, the data is taken to be a ZIP
    # unread (no real data holds that many), which keeps the work per entry bounded. The
    # signature cannot overlap itself, so count() sees every place one starts.
    if data.count(_EOCD, start, len(data) - 18) > _MAX_END_RECORDS:
        return True
    p = data.rfind(_EOCD, start)
    further_back: list[int] = []
    while p != -1:
        if p + 22 <= len(data):
            disk, cd_disk, _, _, cd_size, cd_offset = struct.unpack_from("<4H2I", data, p + 4)
            if disk in (0, 0xFFFF) and cd_disk in (0, 0xFFFF):
                return True
            if p >= 20 and data[p - 20 : p - 16] == b"PK\x06\x07":
                return True
            if p - cd_size >= 0:
                if data[p - cd_size : p - cd_size + 4] == _CENTRAL_HEADER:
                    return True
            elif read_at is not None and total - len(data) + p - cd_size >= 0:
                further_back.append(total - len(data) + p - cd_size)
            # The directory offset the record declares, as unzip reads it, counted from the
            # start of the whole (for an entry, of the entry's data).
            at = cd_offset - (total - len(data)) if read_at is not None else cd_offset
            if at >= 0:
                if data[at : at + 4] == _CENTRAL_HEADER:
                    return True
            elif read_at is not None:
                further_back.append(cd_offset)
        p = data.rfind(_EOCD, start, p + 3)
    if further_back and read_at is not None:
        return _CENTRAL_HEADER in read_at(further_back, 4)
    return False


class _Untrusted(NamedTuple):
    """Why a ZIP cannot be trusted: the message and details of its ``archive_integrity``."""

    message: str
    details: str | None = None


class ContentValidator:
    """Validates file content for embedded threats.

    Checks for:
    - Archive bombs (zip bombs, billion laughs)
    - Embedded scripts in images (polyglot files)
    - Suspicious archive contents
    - Image rewriting capability (with Pillow)
    """

    def __init__(
        self,
        rewrite_images: bool = False,
        max_decompress_size: int = MAX_DECOMPRESS_SIZE,
        max_decompress_ratio: int = MAX_DECOMPRESS_RATIO,
        max_archive_entries: int = MAX_ARCHIVE_ENTRIES,
        max_archive_depth: int = MAX_ARCHIVE_DEPTH,
        max_image_pixels: int = MAX_IMAGE_PIXELS,
        block_active_content: bool = False,
        block_csv_formulas: bool = False,
    ) -> None:
        self.block_active_content = block_active_content
        self.block_csv_formulas = block_csv_formulas
        self.max_image_pixels = check_pixel_limit(max_image_pixels)
        if rewrite_images:
            # A requested check that cannot run is a configuration error, reported at start-up,
            # never a per-upload finding that lets the upload pass.
            try:
                import PIL  # noqa: F401
            except ImportError as exc:
                raise ImportError(
                    "rewrite_images needs Pillow: pip install 'upload-sentinel[image]'"
                ) from exc
        self.rewrite_images = rewrite_images
        self.max_decompress_size = check_limit("max_unpacked_size", max_decompress_size)
        self.max_decompress_ratio = check_limit("max_compression_ratio", max_decompress_ratio)
        self.max_archive_entries = check_limit("max_archive_entries", max_archive_entries)
        self.max_archive_depth = check_limit("max_archive_depth", max_archive_depth)
        if block_active_content:
            try:
                import pikepdf  # noqa: F401
            except ImportError as exc:
                raise ImportError(
                    "block_active_content needs pikepdf to read PDFs: "
                    "pip install 'upload-sentinel[pdf]'"
                ) from exc
            # Process-wide, so set from the default, not this validator's own limit: the total
            # this validator allows is enforced by its own budget.
            set_qpdf_limits(MAX_DECOMPRESS_SIZE)

    def validate(self, upload: UploadInput) -> list[ValidationFinding]:
        # Fail closed: a check that breaks on some input must fail the file, never raise out
        # of validate (a service would answer 500) and never let the file pass unexamined.
        try:
            return self._validate(upload)
        except Exception as exc:  # noqa: BLE001 - any failure here is reported, not raised
            return [
                _fail(
                    "content_not_inspected",
                    ValidationSeverity.HIGH,
                    f"Content checks could not complete ({type(exc).__name__}); content unknown",
                    "A content check failed on this file, so it cannot be vouched for.",
                )
            ]

    def _validate(self, upload: UploadInput) -> list[ValidationFinding]:
        # Fail closed: never wave through a file we could not inspect in full.
        if upload.truncated:
            return [
                _fail(
                    "content_not_inspected",
                    ValidationSeverity.HIGH,
                    f"File ({upload.size} bytes) is too large to inspect; content checks skipped",
                    "Only part of the file was loaded, so it cannot be vouched for.",
                )
            ]

        findings: list[ValidationFinding] = []
        ext = type_ext(basename(upload.filename))
        data = upload.data

        if ext in _UNINSPECTED_EXTS:
            # Nothing here parses this format, so nothing inside it has been looked at.
            return [
                _fail(
                    "content_not_inspected",
                    ValidationSeverity.HIGH,
                    f"Archive format '{ext}' cannot be inspected; its contents are unknown",
                    "Only ZIP-based archives are opened. Allow this format only with content "
                    "checks off for it, and scan it with another tool.",
                )
            ]
        renamed = uninspected_archive_format(data)
        if renamed is not None:
            return [
                _fail(
                    "content_not_inspected",
                    ValidationSeverity.HIGH,
                    f"File is a {renamed} archive, which cannot be inspected; its contents are "
                    "unknown",
                    "Recognised by its bytes, whatever the file is named. Only ZIP-based "
                    "archives are opened.",
                )
            ]
        if ext in _ARCHIVE_EXTS or looks_like_zip(data):
            findings.extend(self._check_archive(data))
        if ext in _IMAGE_EXTS:
            findings.extend(self._check_image(data, ext))
        if ext in _SVG_EXTS:
            findings.extend(self._check_svg(data))
        if ext in _HTML_EXTS:
            findings.extend(self._check_html())
        if ext in TEXT_EXTENSIONS:
            findings.append(check_text(data, ext))

        if self.block_active_content:
            findings.extend(self._check_active_content(data, ext))
        if self.block_csv_formulas and ext in CSV_EXTENSIONS:
            findings.append(self._check_csv_formulas(data))

        # General polyglot detection
        findings.extend(self._check_polyglot(data))

        return findings

    def _open_zip(self, data: bytes) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo]] | _Untrusted:
        """Parse and verify one ZIP: the reader and its entries, or why it cannot be trusted."""
        try:
            zf = zipfile.ZipFile(io.BytesIO(data), "r")
            entries = zf.infolist()
        except Exception:
            # Anything we cannot parse cleanly is rejected (parsers disagree on junk).
            return _Untrusted("File has an archive extension but is not a valid ZIP archive")

        if any(e.flag_bits & _UNREADABLE_FLAGS for e in entries):
            return _Untrusted("Archive has encrypted or patched entries, which cannot be inspected")

        # Data before the first entry or after the end record lets two readers see two different
        # archives: a reader that takes the last end record (Python, unzip) and one that walks
        # the entries in file order. A real document or archive has neither.
        try:
            canonical = (
                _is_canonical_zip(data, zf, entries)
                and _entries_are_contiguous(data, zf, entries)
                and _entries_hold_what_they_declare(
                    data, zf, entries, self.max_decompress_size, self.max_decompress_ratio
                )
            )
        except Exception:  # an unexpected shape is never a pass
            canonical = False
        if not canonical:
            return _Untrusted(
                "Archive has data outside its listed entries, or entries that disagree "
                "with its directory",
                "Readers can disagree about which archive this is, so its entry list "
                "cannot be trusted.",
            )

        # Python's zip reader cuts an entry name at the first NUL, other extractors do not,
        # so such a name can hide its real extension or path. Judge the original name.
        if any("\x00" in e.orig_filename for e in entries):
            return _Untrusted(
                "Archive contains an entry whose name has a NUL byte",
                "Parsers disagree on where such a name ends, so the real name is ambiguous.",
            )
        return zf, entries

    def _check_csv_formulas(self, data: bytes) -> ValidationFinding:
        """Opt-in: a CSV cell a spreadsheet would run as a formula fails (OWASP CSV Injection).
        Positions are reported, never the cell's text, which is the attacker's payload."""
        cells = formula_cells(data)
        if cells is None:
            return _fail(
                "csv_formula",
                ValidationSeverity.HIGH,
                "The first line is a sep= line that names no usable separator",
                "A spreadsheet splits cells on the character a first line sep= names, so the "
                "cells cannot be checked. Remove the line or name one separator character.",
            )
        if cells:
            where = ", ".join(f"line {line} cell {cell}" for line, cell in cells)
            return _fail(
                "csv_formula",
                ValidationSeverity.HIGH,
                f"Cells start with a formula character: {where}",
                "A spreadsheet opening this file would run them as formulas. block_csv_formulas "
                "is on; to accept such values, prefix them with a single quote when exporting.",
            )
        return ValidationFinding(
            check="csv_formula",
            severity=ValidationSeverity.INFO,
            message="No cell starts with a formula character",
            owasp_reference=OWASP_REF,
            passed=True,
        )

    def _active_in(
        self, data: bytes, ext: str, depth: int, budget: list[int]
    ) -> tuple[bool, str | None]:
        """(is a document, why it is active or None) for ``data`` and, down to
        ``max_archive_depth`` levels, for the documents and ZIPs inside it.

        ``budget`` is the unpacked bytes still allowed, shared with every level. Each ZIP level
        is charged its declared total before anything in it is read, as the archive check counts
        it, and every read of an entry is capped at its declared size, so the work is a small
        multiple of the archive limits. A level that breaks them is not read at all (the archive
        findings fail it), and the budget is then spent, so nothing more is read anywhere."""
        kinds = _document_kinds(data, ext)
        if len(kinds) > 1:
            # Each reader opens it as the kind it expects, so it is checked as none of them.
            return True, f"it reads as more than one kind of document ({', '.join(kinds)})"
        kind = kinds[0] if kinds else None
        if kind == "PDF":
            limit = min(self.max_decompress_ratio * len(data), budget[0])
            return True, pdf_active_content(data, limit)
        if kind == "legacy Office (OLE)":
            return True, "it is a legacy binary Office file (OLE), which cannot be checked"
        if kind == "RTF":
            return True, rtf_active_content(data)
        if kind == "flat OpenDocument":
            return flat_odf_active_content(data, ext)
        if kind != "ZIP":
            return False, None
        opened = self._open_zip(data)
        if isinstance(opened, _Untrusted):
            return False, None  # archive_integrity already fails it
        zf, entries = opened
        declared = sum(e.file_size for e in entries)
        if declared > budget[0] or declared > self.max_decompress_ratio * len(data):
            budget[0] = -1  # archive_size or archive_bomb fails it; read nothing more
            return False, None
        budget[0] -= declared
        # Verified by _open_zip within those limits; never decompress anything else.
        if any(e.compress_type not in _READABLE_METHODS for e in entries):
            return True, "an entry uses a compression method this check cannot read"
        kind = package_kind(entries)
        if kind is not None:
            reason = zip_active_content(zf, name_views(entries), kind)
            if reason is not None:
                return True, reason
        if depth >= self.max_archive_depth:
            return kind is not None, None  # deeper ZIPs fail archive_nesting
        for e in entries:
            head, tail, _ = _peek_entry(zf, e)
            inner_exts = [type_ext(entry_file_name(v.filename)) for v in name_views([e])]
            scannable = [x for x in inner_exts if is_pdf(head, x) or is_rtf(head, x)]
            if not (
                scannable
                or (len(head) >= _SIGNATURE_SPAN and may_be_rtf(head))
                or head[:8] == CFB_SIGNATURE
                or head[:4] == b"PK\x03\x04"
                or _has_zip_end_record(tail, functools.partial(_entry_bytes_at, zf, e), e.file_size)
            ):
                continue
            inner_ext = scannable[0] if scannable else inner_exts[0]
            _, reason = self._active_in(read_entry(zf, e), inner_ext, depth + 1, budget)
            if reason is not None:
                return True, f"{_quoted(e.filename)!r} inside it: {reason}"
            if budget[0] < 0:
                return kind is not None, None  # archive_size or archive_bomb fails it
        return kind is not None, None

    def _check_active_content(self, data: bytes, ext: str) -> list[ValidationFinding]:
        """Opt-in: documents that can run code or carry files fail (PDF, Office, OpenDocument,
        RTF), and so does a file with one inside it; legacy binary Office files cannot be
        checked, so they fail."""
        budget = [min(self.max_decompress_size, self.max_decompress_ratio * len(data))]
        try:
            is_document, reason = self._active_in(data, ext, 1, budget)
        except Exception:  # noqa: BLE001 - a document that cannot be read is never a pass
            is_document, reason = True, "it could not be read"
        if reason is None and not is_document:
            return []  # not a document, and no active document inside
        if reason is not None:
            return [
                _fail(
                    "active_content",
                    ValidationSeverity.HIGH,
                    f"Document has active content: {reason}",
                    "block_active_content is on. Strip it with a document sanitiser, or turn "
                    "the option off for documents you trust.",
                )
            ]
        return [
            ValidationFinding(
                check="active_content",
                severity=ValidationSeverity.INFO,
                message="No active content found in the document",
                owasp_reference=OWASP_REF,
                passed=True,
            )
        ]

    def _check_archive(self, data: bytes) -> list[ValidationFinding]:
        """Check an archive, and the archives inside it, for bombs and dangerous contents.

        Nested ZIPs (found by their bytes) are opened down to ``max_archive_depth`` levels. Entry
        count, unpacked size and ratio are one budget for every level, and nothing more is
        read once it is spent, so nesting cannot multiply the work or hide a bomb.
        """
        findings: list[ValidationFinding] = []
        # (prefix, entry) for every level; findings show an entry as prefix plus its label, the
        # prefix being "outer!" for a nested level. Labels are built only for the few names a
        # message shows: one long outer name times many inner entries would otherwise be huge.
        entries: list[tuple[str, zipfile.ZipInfo]] = []
        nesting: list[tuple[str, zipfile.ZipInfo, str]] = []
        links: list[tuple[str, zipfile.ZipInfo]] = []
        mistyped: list[tuple[str, zipfile.ZipInfo]] = []
        inner_bombs: list[str] = []
        total = 0  # declared uncompressed size of every entry collected so far
        queue: list[tuple[str, bytes, int]] = [("", data, 1)]
        while queue:
            prefix, blob, depth = queue.pop(0)
            if (
                total > self.max_decompress_size
                or total > self.max_decompress_ratio * len(data)
                or len(entries) > self.max_archive_entries
            ):
                break  # the size and count findings fail it; open no more levels
            opened = self._open_zip(blob)
            if isinstance(opened, _Untrusted):
                message = opened.message
                if prefix:
                    message = f"Nested archive {ascii(prefix[:-1])}: {message}"
                return [
                    _fail("archive_integrity", ValidationSeverity.HIGH, message, opened.details)
                ]
            zf, level = opened
            entries.extend((prefix, e) for e in level)
            links.extend((prefix, e) for e in level if _is_symlink_entry(e, blob))
            declared = sum(e.file_size for e in level)
            total += declared
            if prefix and declared > self.max_decompress_ratio * len(blob):
                inner_bombs.append(prefix[:-1])
                continue
            if (
                total > self.max_decompress_size
                or total > self.max_decompress_ratio * len(data)
                or len(entries) > self.max_archive_entries
            ):
                continue  # the size and count findings fail it; read nothing more
            for e in level:
                # An empty directory entry holds nothing to mismatch, so it has no type here.
                exts = [
                    type_ext(entry_file_name(v.filename))
                    for v in name_views([e])
                    if e.file_size or not v.filename.endswith("/")
                ]
                try:
                    head, tail, not_text = _peek_entry(
                        zf, e, any(x in TEXT_EXTENSIONS for x in exts)
                    )
                    is_zip = head[:4] == b"PK\x03\x04" or _has_zip_end_record(
                        tail, functools.partial(_entry_bytes_at, zf, e), e.file_size
                    )
                    inner = zf.read(e) if is_zip and depth < self.max_archive_depth else b""
                except Exception:  # verified above, so this is never expected; never a pass
                    return [
                        _fail(
                            "archive_integrity",
                            ValidationSeverity.HIGH,
                            f"Archive entry {ascii(prefix + _entry_label(e))} could not be read",
                        )
                    ]
                # The entry must be what its name says, like an upload (signatures only cover
                # the start of a file, and the head read here is longer than any of them), and
                # one named as text must hold text.
                if not_text is not None or any(
                    entry_ext in SIGNATURES
                    and entry_ext not in _ENTRY_SIGNATURE_EXEMPT
                    and signature_match(SIGNATURES[entry_ext], entry_ext, head) is None
                    for entry_ext in exts
                ):
                    mistyped.append((prefix, e))
                # By bytes: what an extractor will meet, whatever the entry is called.
                if uninspected_archive_format(head):
                    nesting.append((prefix, e, "an archive format that cannot be inspected"))
                elif is_zip:
                    if depth >= self.max_archive_depth:
                        nesting.append(
                            (prefix, e, f"more than {self.max_archive_depth} levels deep")
                        )
                    else:
                        # one prefix string per nested archive, shared by all its entries
                        queue.append((prefix + _entry_label(e) + "!", inner, depth + 1))

        # Check entry count
        if len(entries) > self.max_archive_entries:
            findings.append(
                _fail(
                    "archive_entry_count",
                    ValidationSeverity.HIGH,
                    f"Archive contains {len(entries)} entries (max: {self.max_archive_entries})",
                    "Excessive file count in archives can be a DoS vector.",
                )
            )

        # Check for zip bomb (decompression ratio)
        compressed_size = len(data)
        total_uncompressed = sum(e.file_size for _, e in entries)

        if inner_bombs:
            findings.append(
                _fail(
                    "archive_bomb",
                    ValidationSeverity.CRITICAL,
                    f"Possible zip bomb inside the archive: {[ascii(n) for n in inner_bombs[:5]]} "
                    f"unpack to more than {self.max_decompress_ratio} times their size",
                )
            )
        elif compressed_size > 0:
            ratio = total_uncompressed / compressed_size
            if ratio > self.max_decompress_ratio:
                findings.append(
                    _fail(
                        "archive_bomb",
                        ValidationSeverity.CRITICAL,
                        f"Possible zip bomb detected! Compression ratio: {ratio:.0f}:1 "
                        f"(max: {self.max_decompress_ratio}:1). "
                        f"Compressed: {compressed_size} bytes, "
                        f"Uncompressed: {total_uncompressed} bytes",
                    )
                )
            else:
                findings.append(
                    ValidationFinding(
                        check="archive_bomb",
                        severity=ValidationSeverity.INFO,
                        message=(
                            f"Archive compression ratio OK: {ratio:.1f}:1 "
                            f"(max: {self.max_decompress_ratio}:1)"
                        ),
                        owasp_reference=OWASP_REF,
                        passed=True,
                    )
                )

        # Check total uncompressed size
        if total_uncompressed > self.max_decompress_size:
            findings.append(
                _fail(
                    "archive_size",
                    ValidationSeverity.HIGH,
                    f"Archive uncompressed size ({total_uncompressed} bytes) "
                    f"exceeds limit ({self.max_decompress_size} bytes)",
                )
            )

        # Check for dangerous file types in archive
        def dangerous_entry(name: str) -> bool:
            base = entry_file_name(name.replace("\x00", "").replace("%00", ""))
            return (
                cut_at_separator(type_ext(base)) in DANGEROUS_EXTENSIONS
                or is_dangerous_name(base)
                or bool(dangerous_inner_extensions(base))
            )

        dangerous_entries = [
            (p, e) for p, e in entries if any(dangerous_entry(v.filename) for v in name_views([e]))
        ]
        if dangerous_entries:
            more = f" (and {len(dangerous_entries) - 5} more)" if len(dangerous_entries) > 5 else ""
            findings.append(
                _fail(
                    "archive_dangerous_contents",
                    ValidationSeverity.HIGH,
                    f"Archive contains files with dangerous extensions: "
                    f"{_shown(dangerous_entries)}{more}",
                )
            )

        # Check for path traversal in archive entries
        traversal_entries = [
            (p, e) for p, e in entries if any(_is_unsafe_entry(v.filename) for v in name_views([e]))
        ]
        if traversal_entries:
            findings.append(
                _fail(
                    "archive_path_traversal",
                    ValidationSeverity.CRITICAL,
                    f"Archive contains path traversal entries: {_shown(traversal_entries)}",
                    "Zip Slip vulnerability — archive entries attempt to write outside "
                    "the target directory.",
                )
            )

        # Names an extractor cannot write safely, or that disguise what they are: the same
        # rules as an uploaded file name, for every folder and file name in the entry's path.
        # An entry that holds data but has no file name once its name is resolved (".", "./")
        # cannot be extracted as a file, so it fails closed.
        unsafe_names = [
            (p, e)
            for p, e in entries
            if any(
                unsafe_path_component(p)
                for view in name_views([e])
                for p in re.split(r"[/\\]", view.filename)
                if p
            )
            or (e.file_size and any(not entry_file_name(v.filename) for v in name_views([e])))
        ]
        if unsafe_names:
            findings.append(
                _fail(
                    "archive_unsafe_names",
                    ValidationSeverity.HIGH,
                    "Archive contains unsafe entry names: "
                    f"{[ascii(n) for n in _shown(unsafe_names)]}",
                    "An entry uses a Windows device name (CON, NUL, COM1...), a character "
                    "Windows forbids, or a control or invisible character that can hide its "
                    "real name, or holds data under a name with no file name in it.",
                )
            )

        # Symbolic links: an extractor that honours them can be steered outside the target
        # directory by a link entry followed by a file written "through" it.
        if links:
            findings.append(
                _fail(
                    "archive_symlink",
                    ValidationSeverity.HIGH,
                    f"Archive contains symbolic link entries: {_shown(links)}",
                    "An extractor that recreates links can be made to write outside the target "
                    "directory. Legitimate uploads (documents, images, archives of files) do not "
                    "need them.",
                )
            )

        if mistyped:
            findings.append(
                _fail(
                    "archive_type_mismatch",
                    ValidationSeverity.HIGH,
                    f"Archive contains files that are not the type their name says: "
                    f"{[ascii(n) for n in _shown(mistyped)]}",
                    "Their content does not start with the signature of their extension, or, "
                    "for a text type, is not plain text, as an uploaded file would have to.",
                )
            )

        # Archives inside that were not opened: too deep, or in a format nothing here parses.
        if nesting:
            findings.append(
                _fail(
                    "archive_nesting",
                    ValidationSeverity.HIGH,
                    f"Archive contains archives that were not inspected: "
                    f"{[f'{p}{_entry_label(e)} ({why})' for p, e, why in nesting[:5]]}",
                    "Whatever is inside them is unknown, including paths an extractor would "
                    "follow.",
                )
            )

        return findings

    def _check_image(self, data: bytes, ext: str) -> list[ValidationFinding]:
        """Check images for embedded content and their pixel count (from the header, never by
        decoding), and optionally check they re-encode."""
        findings: list[ValidationFinding] = []
        lowered = data.lower()  # bytes.lower() is ASCII-only

        for pattern, desc in _IMAGE_PATTERNS:
            if pattern in lowered:
                findings.append(
                    _fail(
                        "image_embedded_content",
                        ValidationSeverity.HIGH,
                        f"Suspicious content detected in image: {desc}",
                        "Image file contains embedded code that could execute in certain contexts.",
                    )
                )

        size = image_size(ext, data)
        if size is None:
            findings.append(
                _fail(
                    "image_dimensions",
                    ValidationSeverity.HIGH,
                    "Image dimensions could not be read from the header",
                    "An image whose size cannot be confirmed is refused rather than decoded.",
                )
            )
        elif size[0] * size[1] > self.max_image_pixels:
            findings.append(
                _fail(
                    "image_dimensions",
                    ValidationSeverity.HIGH,
                    f"Image is {size[0]} x {size[1]} pixels, over the limit of "
                    f"{self.max_image_pixels:,} pixels",
                    "Decoding it could exhaust memory (a pixel flood).",
                )
            )
        else:
            findings.append(
                ValidationFinding(
                    check="image_dimensions",
                    severity=ValidationSeverity.INFO,
                    message=f"Image is {size[0]} x {size[1]} pixels, within the limit",
                    owasp_reference=OWASP_REF,
                    passed=True,
                )
            )
            # Rewriting decodes the image, so it only runs once the size is known to be safe.
            if self.rewrite_images:
                findings.append(self._rewrite_image(data))

        return findings

    def _rewrite_image(self, data: bytes) -> ValidationFinding:
        """Check that an image re-encodes cleanly (requires Pillow); writes nothing."""
        try:
            from upload_sentinel.sanitizers.image import rewrite_image

            clean = rewrite_image(data, max_pixels=self.max_image_pixels)
            return ValidationFinding(
                check="image_rewrite",
                severity=ValidationSeverity.INFO,
                message=f"Image re-encodes cleanly ({len(clean)} bytes after rewrite)",
                owasp_reference=OWASP_REF,
                passed=True,
                details=(
                    "Nothing is written to disk. Call "
                    "upload_sentinel.sanitizers.image.rewrite_image() on the upload to get "
                    "the clean bytes and store those instead of the original."
                ),
            )
        except Exception as e:
            return _fail(
                "image_rewrite",
                ValidationSeverity.HIGH,
                f"Failed to rewrite image (may be corrupted or malicious): {e}",
            )

    def _check_svg(self, data: bytes) -> list[ValidationFinding]:
        """Check SVG files for active content. A file the scan cannot read in full fails."""
        findings: list[ValidationFinding] = []
        lowered = data.lower()

        def unreadable(why: str) -> None:
            findings.append(
                _fail("svg_encoding", ValidationSeverity.HIGH, f"SVG cannot be scanned: {why}")
            )

        # UTF-16/32 (BOM or embedded NULs) would hide every ASCII pattern below from us
        # while a browser still renders the file, so refuse to vouch for it.
        if data.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in data:
            unreadable("it uses a non-ASCII-compatible encoding (UTF-16/32)")
        declared = _find_xml_decl_encoding(lowered)
        if declared is not None and declared.strip(ASCII_WHITESPACE.encode("ascii")) not in (
            _SVG_ENCODINGS
        ):
            unreadable("it declares an encoding the scan cannot read")
        if _SVG_DECLARATION_RE.search(lowered) or _has_internal_subset(lowered):
            unreadable(
                "it has an internal DTD subset, which can add attributes or entities the scan "
                "cannot see"
            )
        if _SVG_NAMED_REF_RE.search(lowered):
            unreadable("it uses a named character reference XML does not define")

        threats: list[str] = [
            f"<{name.decode('ascii')}> element"
            for name in dict.fromkeys(m.group(1) for m in _SVG_ACTIVE_RE.finditer(lowered))
        ]
        if _has_svg_event_handler(lowered):
            threats.append("event handler attribute")
        decoded = _decode_char_refs(lowered)
        threats.extend(desc for pattern, desc in _SVG_THREATS if pattern in decoded)
        if b"<?xml-stylesheet" in lowered:
            threats.append("xml-stylesheet processing instruction")
        ws = ASCII_WHITESPACE.encode("ascii")
        values = [m.group(1) for m in _SVG_HREF_RE.finditer(lowered)]
        # An animation of an href, found and read with character references decoded. Every
        # animation value in the file is judged: these are byte patterns, not a parser, so the
        # values are not tied to one element.
        if _SVG_ANIMATES_HREF_RE.search(decoded):
            values += [
                v for m in _SVG_ANIMATION_VALUE_RE.finditer(decoded) for v in m.group(1).split(b";")
            ]
        if any(not v.strip(ws).startswith(b"#") for v in values):
            threats.append("href to external or non-fragment resource")

        for desc in threats:
            findings.append(
                _fail(
                    "svg_script",
                    ValidationSeverity.CRITICAL,
                    f"Active content in SVG: {desc}",
                    "SVGs can contain JavaScript that executes when the image is "
                    "rendered in a browser.",
                )
            )

        if not findings:
            findings.append(
                ValidationFinding(
                    check="svg_script",
                    severity=ValidationSeverity.INFO,
                    message="No active content detected in SVG",
                    owasp_reference=OWASP_REF,
                    passed=True,
                )
            )

        return findings

    def _check_html(self) -> list[ValidationFinding]:
        """Flag HTML uploads as inherently risky."""
        return [
            _fail(
                "html_upload",
                ValidationSeverity.HIGH,
                "HTML file upload detected — HTML files can contain active content (XSS risk)",
                "OWASP recommends against allowing HTML uploads unless absolutely necessary. "
                "If required, serve them with Content-Type: text/plain or from a "
                "separate domain.",
            )
        ]

    def _check_polyglot(self, data: bytes) -> list[ValidationFinding]:
        """Detect polyglot files (files valid as multiple types)."""
        header = data[: _LIMITS["header_read_bytes"]]

        # GIFAR: file that's both a GIF and a JAR/ZIP
        if header[:3] == b"GIF" and b"PK\x03\x04" in header:
            return [
                _fail(
                    "polyglot_detection",
                    ValidationSeverity.CRITICAL,
                    "GIFAR polyglot detected: file is both a GIF image and a ZIP/JAR archive",
                )
            ]
        return []
