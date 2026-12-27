#!/usr/bin/env python3
"""Generate the conformance vectors in spec/vectors/ (cases + binary inputs).

The *inputs* are authored here; the *expected* findings are computed with the Python
reference implementation and written to JSON. That makes the corpus only as correct as
the reviewer's eyes: after regenerating, read the diff (and `--table`) before committing.

    python scripts/gen_vectors.py            # rewrite spec/vectors/
    python scripts/gen_vectors.py --table    # also print a one-line-per-case review table
"""

from __future__ import annotations

import io
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from upload_sentinel.core import UploadSentinel  # noqa: E402
from upload_sentinel.models import UploadInput  # noqa: E402
from upload_sentinel.policy import Policy  # noqa: E402

sys.path.insert(0, str(ROOT))
from tests.pdfbuild import build_pdf  # noqa: E402

OUT = ROOT / "spec" / "vectors"
FILES = OUT / "files"


# ---- data part constructors -------------------------------------------------
def t(s: str) -> dict[str, Any]:
    return {"text": s}


def h(x: str) -> dict[str, Any]:
    return {"hex": x}


def rep(hexbyte: str, n: int) -> dict[str, Any]:
    return {"repeat": {"hex": hexbyte, "count": n}}


def fl(name: str) -> dict[str, Any]:
    return {"file": f"files/{name}"}


PDF = [t("%PDF-1.4\n%%EOF\n")]


# Smallest real headers (1 x 1 pixel), so image cases pass the image_dimensions check and keep
# testing what they were written for.
def png_of(w: int, h_: int) -> list[dict[str, Any]]:
    ihdr = b"IHDR" + struct.pack(">IIBBBBB", w, h_, 8, 2, 0, 0, 0)
    tail = struct.pack(">I", 13) + ihdr + struct.pack(">I", zlib.crc32(ihdr))
    return [h("89504e470d0a1a0a" + tail.hex())]


# Start of scan for one component, then end of image: the header ends here.
JPG_SOS = "ffda000801010000" + "3f00" + "ffd9"


def jpg_of(w: int, h_: int) -> list[dict[str, Any]]:
    sof = "ffc0000b08" + struct.pack(">HH", h_, w).hex() + "01011100"
    return [h("ffd8" + "ffe000104a46494600010100000100010000" + sof + JPG_SOS)]


def gif_frame(sw: int, sh: int, left: int, top: int, fw: int, fh: int) -> list[dict[str, Any]]:
    head = b"GIF89a" + struct.pack("<HHBBB", sw, sh, 0, 0, 0)
    frame = b"\x2c" + struct.pack("<HHHHB", left, top, fw, fh, 0) + b"\x02\x02\x4c\x01\x00"
    return [h((head + frame + b"\x3b").hex())]


def bmp_of(w: int, h_: int) -> list[dict[str, Any]]:
    head = b"BM" + struct.pack("<IHHI", 58, 0, 0, 54)
    return [h((head + struct.pack("<IiiHHIIiiII", 40, w, h_, 1, 24, 0, 4, 0, 0, 0, 0)).hex())]


def tif_pages(*pages: tuple[int, int]) -> list[dict[str, Any]]:
    out = bytearray(b"II*\x00" + struct.pack("<I", 8))
    for i, (w, h_) in enumerate(pages):
        out += struct.pack("<H", 2) + struct.pack("<HHII", 256, 4, 1, w)
        out += struct.pack("<HHII", 257, 4, 1, h_)
        out += struct.pack("<I", 0 if i == len(pages) - 1 else len(out) + 4)
    return [h(bytes(out).hex())]


def webp_of(chunk: bytes, body: bytes) -> list[dict[str, Any]]:
    head = b"RIFF" + struct.pack("<I", 12 + len(body)) + b"WEBP" + chunk
    return [h((head + struct.pack("<I", len(body)) + body).hex())]


_IHDR = b"IHDR" + struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
PNG = [
    h(
        "89504e470d0a1a0a"
        + (struct.pack(">I", 13) + _IHDR + struct.pack(">I", zlib.crc32(_IHDR))).hex()
    )
]
JPG = [h("ffd8" + "ffe000104a46494600010100000100010000" + "ffc0000b080001000101011100" + JPG_SOS)]
GIF = [h(b"GIF89a".hex() + struct.pack("<HHBBB", 1, 1, 0, 0, 0).hex() + "3b")]
BMP = [
    h(
        (
            b"BM"
            + struct.pack("<IHHI", 58, 0, 0, 54)
            + struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0)
        ).hex()
    ),
    rep("00", 4),
]
TIF = [
    h(
        (
            b"II*\x00"
            + struct.pack("<IH", 8, 2)
            + struct.pack("<HHII", 256, 4, 1, 1)
            + struct.pack("<HHII", 257, 4, 1, 1)
            + struct.pack("<I", 0)
        ).hex()
    )
]


# ---- policies -----------------------------------------------------------------
def pol(
    allowed: list[str] | None = None,
    blocked: list[str] | None = None,
    size: str | int | None = None,
    ct: list[str] | None = None,
    magic: bool = True,
    require_sig: bool = False,
    content: bool = True,
    filename: bool = True,
    max_length: int | None = None,
    allowed_chars: str | None = None,
    double: bool = True,
    null: bool = True,
    max_pixels: int | None = None,
    active: bool = False,
    content_opts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rules: dict[str, Any] = {}
    ext: dict[str, Any] = {}
    if allowed:
        ext["allowed"] = allowed
    if blocked:
        ext["mode"] = "blocklist"
        ext["blocked"] = blocked
    if not double:
        ext["check_double_extensions"] = False
    if not null:
        ext["check_null_bytes"] = False
    if ext:
        rules["extensions"] = ext
    if ct:
        rules["content_types"] = {"allowed": ct}
    if size is not None:
        rules["file_size"] = {"max": size}
    fn: dict[str, Any] = {}
    if not filename:
        fn["check"] = False
    if max_length is not None:
        fn["max_length"] = max_length
    if allowed_chars is not None:
        fn["allowed_chars"] = allowed_chars
    if fn:
        rules["filename"] = fn
    if not magic:
        rules["magic_bytes"] = {"enabled": False}
    elif require_sig:
        rules["magic_bytes"] = {"require_signature": True}
    if not content:
        rules["content"] = {"check": False}
    elif max_pixels is not None:
        rules["content"] = {"max_image_pixels": max_pixels}
    elif active:
        rules["content"] = {"block_active_content": True}
    elif content_opts:
        rules["content"] = dict(content_opts)
    return {"version": "1", "rules": rules}


# ---- binary inputs ----------------------------------------------------------------
def make_zip(entries: list[tuple[str, bytes]], compress: bool = True) -> bytes:
    buf = io.BytesIO()
    method = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", method) as zf:
        for name, data in entries:
            zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            zi.compress_type = method
            zf.writestr(zi, data)
    return buf.getvalue()


def make_hidden_archives() -> dict[str, bytes]:
    """Zips where one reader sees a benign archive and another sees a hostile one."""
    benign = make_zip([("a.txt", b"hi")])
    evil = make_zip([("../../evil.txt", b"x")])
    outer = bytearray(evil)
    eocd = outer.rfind(b"PK\x05\x06")
    outer[eocd + 20 : eocd + 22] = len(benign).to_bytes(2, "little")
    commented = bytearray(benign)
    commented[-2:] = (14).to_bytes(2, "little")
    return {
        "zip_inner_in_comment.zip": bytes(outer[: eocd + 22]) + benign,
        "zip_prefixed.zip": evil + benign,
        "zip_trailing_junk.zip": evil + b"JUNK" * 10,
        "zip_comment_ok.zip": bytes(commented) + b"made by a tool",
    }


def rebuild_directory(data: bytes, keep: int, junk_before_directory: bytes = b"") -> bytes:
    """Rewrite a zip so its central directory lists only the first `keep` entries (the rest of
    the local entries stay in the body, where only a reader walking local headers sees them)."""
    zf = zipfile.ZipFile(io.BytesIO(data))
    records, pos = [], zf.start_dir
    for _ in zf.infolist():
        n, m, k = struct.unpack("<HHH", data[pos + 28 : pos + 34])
        records.append(data[pos : pos + 46 + n + m + k])
        pos += 46 + n + m + k
    directory = b"".join(records[:keep])
    body = data[: zf.start_dir] + junk_before_directory
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, keep, keep, len(directory), len(body), 0)
    return body + directory + eocd


class _NoSeek(io.RawIOBase):
    def __init__(self) -> None:
        self.buf = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b: bytes) -> int:  # type: ignore[override]
        self.buf += b
        return len(b)


def make_streamed_zip() -> bytes:
    """A zip written without seeking, so every entry uses a data descriptor."""
    stream = _NoSeek()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in [("a.txt", b"hello" * 100), ("b.txt", b"world")]:
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED  # a ZipInfo defaults to stored
            zf.writestr(info, content)
    return bytes(stream.buf)


def make_descriptor_zip(
    payload: bytes, usize: int, crc: int, method: int = 8, descriptor: bytes | None = None
) -> bytes:
    """One entry written the streaming way: zero sizes in the local header, a data descriptor
    after the data, the real values in the central directory (compressed size = len(payload))."""
    name = b"a.txt"
    csize = len(payload)
    local = struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 8, method, 0, 0x21, 0, 0, 0, len(name), 0)
    if descriptor is None:
        descriptor = struct.pack("<4s3L", b"PK\x07\x08", crc, csize, usize)
    body = local + name + payload + descriptor
    directory = (
        struct.pack(
            "<4s6H3L5H2L",
            b"PK\x01\x02", 20, 20, 8, method, 0, 0x21,
            crc, csize, usize, len(name), 0, 0, 0, 0, 0, 0,
        )
        + name
    )  # fmt: skip
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(directory), len(body), 0)
    return body + directory + eocd


def _raw_deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def make_descriptor_vectors() -> dict[str, bytes]:
    content = b"hello world " * 50
    crc, real = zlib.crc32(content), _raw_deflate(content)
    hidden = (
        struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0x21, 0, 0, 0, 9, 0)
        + b"shell.php"
        + b"<?php ?>"
    )
    bad_size = struct.pack("<4s3L", b"PK\x07\x08", crc, len(real), 1)
    return {
        "zip_descriptor_ok.zip": make_descriptor_zip(real, len(content), crc),
        "zip_descriptor_hidden_header.zip": make_descriptor_zip(real + hidden, len(content), crc),
        "zip_descriptor_stored.zip": make_descriptor_zip(content, len(content), crc, method=0),
        "zip_descriptor_bad_size.zip": make_descriptor_zip(
            real, len(content), crc, descriptor=bad_size
        ),
    }


def make_renamed_local() -> bytes:
    data = bytearray(make_zip([("a.txt", b"hi")]))
    data[30:35] = b"b.php"  # local header says b.php, the central directory says a.txt
    return bytes(data)


def make_zip_modes(entries: list[tuple[str, bytes, int]], create_system: int = 3) -> bytes:
    """A zip whose entries carry the given Unix modes in the high 16 bits of external_attr."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for name, data, mode in entries:
            zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            zi.create_system = create_system
            zi.external_attr = mode << 16
            zf.writestr(zi, data)
    return buf.getvalue()


def make_zip_extra(extra: bytes, attr: int = 0o100644 << 16, create_system: int = 3) -> bytes:
    """A one-entry zip whose entry carries ``extra`` (local and central) and ``attr``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zi = zipfile.ZipInfo("link", date_time=(2020, 1, 1, 0, 0, 0))
        zi.create_system = create_system
        zi.external_attr = attr
        zi.extra = extra
        zf.writestr(zi, b"../../etc/passwd")
    return buf.getvalue()


def make_zip_unicode_path(stored: str, shown: str) -> bytes:
    """A one-entry zip whose entry is stored as ``stored`` and carries an Info-ZIP Unicode Path
    extra field (0x7075) naming it ``shown``."""
    body = b"\x01" + struct.pack("<I", zlib.crc32(stored.encode())) + shown.encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zi = zipfile.ZipInfo(stored, date_time=(2020, 1, 1, 0, 0, 0))
        zi.extra = struct.pack("<HH", 0x7075, len(body)) + body
        zf.writestr(zi, b"hello")
    return buf.getvalue()


def make_zip_header_unicode_paths(local: str | None, central: str | None) -> bytes:
    """A one-entry zip stored as ``notes.txt`` whose local header and central directory record
    each carry a Unicode Path extra field naming ``local`` and ``central`` (None: no field)."""

    def field(shown: str | None) -> bytes:
        if shown is None:
            return b""
        body = b"\x01" + struct.pack("<I", zlib.crc32(b"notes.txt")) + shown.encode()
        return struct.pack("<HH", 0x7075, len(body)) + body

    data = make_zip_unicode_path("notes.txt", "x")
    local_end = data.index(b"PK\x01\x02")
    name_end = 30 + len("notes.txt")
    lx = field(local)
    local_part = data[:26] + struct.pack("<HH", 9, len(lx)) + data[30:name_end] + lx
    local_part += data[name_end + struct.unpack_from("<H", data, 28)[0] : local_end]
    cd = data[local_end : data.rfind(b"PK\x05\x06")]
    cx = field(central)
    cd = cd[:30] + struct.pack("<H", len(cx)) + cd[32 : 46 + 9] + cx
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(local_part), 0)
    return local_part + cd + end


def to_zip64(data: bytes, count: int | None = None, disk: int = 0) -> bytes:
    """Rewrite a zip's end record as ZIP64: record, locator, then an end record of markers."""
    eocd = data.rfind(b"PK\x05\x06")
    _, _, n, _, size_cd, off_cd, _ = struct.unpack("<4H2LH", data[eocd + 4 : eocd + 22])
    body = data[:eocd]
    c = n if count is None else count
    rec = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, disk, disk, c, c, size_cd, off_cd)
    loc = b"PK\x06\x07" + struct.pack("<IQI", 0, len(body), 1)
    end = b"PK\x05\x06" + struct.pack("<4H2LH", *[0xFFFF] * 4, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return body + rec + loc + end


def make_size_lie() -> bytes:
    """A deflated entry whose local header and directory both declare 100 bytes, while its data
    inflates to 50,000: only decompressing the entry shows the real size."""
    out = bytearray(make_zip([("a.txt", b"A" * 50_000)]))
    for sig, usize_at in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        off = out.index(sig)
        out[off + usize_at : off + usize_at + 4] = (100).to_bytes(4, "little")
    return bytes(out)


def make_bzip2_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_BZIP2) as zf:
        info = zipfile.ZipInfo("a.txt", date_time=(2020, 1, 1, 0, 0, 0))  # fixed: reproducible
        info.compress_type = zipfile.ZIP_BZIP2
        zf.writestr(info, b"hello " * 100)
    return buf.getvalue()


def write_files() -> None:
    FILES.mkdir(parents=True, exist_ok=True)
    out = {
        "zip_normal.zip": make_zip([("a.txt", b"hello"), ("dir/b.txt", b"world")]),
        "zip_empty.zip": make_zip([]),
        "zip_bomb.zip": make_zip([("zeros.bin", b"\x00" * 2_000_000)]),
        "zip_bomb_huge.zip": make_zip([("zeros.bin", b"\x00" * 120_000_000)]),
        "zip_slip_dotdot.zip": make_zip([("../evil.txt", b"x")]),
        "zip_slip_nested.zip": make_zip([("a/../../evil.txt", b"x")]),
        "zip_slip_absolute.zip": make_zip([("/etc/cron.d/evil", b"x")]),
        "zip_slip_drive.zip": make_zip([("C:/evil.txt", b"x")]),
        "zip_slip_backslash.zip": make_zip([("a\\..\\evil.txt", b"x")]),
        "zip_dotdot_in_name_ok.zip": make_zip([("notes..final.txt", b"x"), ("d/a..b.txt", b"x")]),
        **make_hidden_archives(),
        **make_descriptor_vectors(),
        "zip_unlisted_entry.zip": rebuild_directory(
            make_zip([("a.txt", b"hi"), ("evil.php", b"<?php ?>")]), keep=1
        ),
        "zip_gap_before_directory.zip": rebuild_directory(
            make_zip([("a.txt", b"hi")]), keep=1, junk_before_directory=b"PK\x03\x04junk"
        ),
        "zip_renamed_local.zip": make_renamed_local(),
        "zip_streamed_ok.zip": make_streamed_zip(),
        "zip_size_lie.zip": make_size_lie(),
        "zip_bzip2.zip": make_bzip2_zip(),
        "zip_symlink.zip": make_zip_modes([("link", b"/etc", 0o120777), ("a.txt", b"x", 0o100644)]),
        "zip_symlink_dos_host.zip": make_zip_modes([("link", b"/etc", 0o120777)], create_system=0),
        "zip_modes_ok.zip": make_zip_modes(
            [("a.txt", b"x", 0o100644), ("run", b"x", 0o100755), ("d/", b"", 0o040755)]
        ),
        "zip_dangerous_exe.zip": make_zip([("setup.exe", b"MZ"), ("ok.txt", b"x")]),
        "zip_dangerous_upper.zip": make_zip([("shell.PHP", b"<?php ?>")]),
        "zip_dangerous_nested.zip": make_zip([("a/b/run.sh", b"#!/bin/sh")]),
        "zip_double_ext.zip": make_zip([("ok.txt", b"x"), ("img/shell.php.jpg", b"x")]),
        "zip_entry_dot_part.zip": make_zip([("a/shell.php/.", b"<?php ?>")]),
        "zip_entry_dot_parts_mixed.zip": make_zip([("./x.png\\./", b"<?php ?>")]),
        "zip_entry_no_file_name.zip": make_zip([("./.", b"data")]),
        "zip_entry_dot_dirs_ok.zip": make_zip(
            [("docs/./", b""), ("photos.png/", b""), ("docs/a.txt", b"hello")]
        ),
        "zip_multi_dot_ok.zip": make_zip(
            [("report.final.v2.pdf", b"%PDF-1.4\n%%EOF\n"), ("v1.2.3.txt", b"x")]
        ),
        "docx_normal.docx": make_zip(
            [("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w/>")]
        ),
        "docx_embedded_xlsm.docx": make_zip(
            [
                ("[Content_Types].xml", b"<Types/>"),
                ("word/document.xml", b"<w/>"),
                ("word/embeddings/Microsoft_Excel_Macro-Enabled_Worksheet.xlsm", b"x"),
            ]
        ),
    }
    # An entry name with a NUL byte, built by patching a same-length placeholder in both the
    # local header and the central directory (zipfile itself would truncate the name).
    nul = make_zip([("ok.txt_evil.exe", b"x")]).replace(b"ok.txt_evil.exe", b"ok.txt\x00evil.exe")
    assert nul.count(b"ok.txt\x00evil.exe") == 2
    out["zip_nul_in_entry_name.zip"] = nul
    corrupt = make_zip([("a.txt", b"hello")])
    out["docx_corrupt.docx"] = corrupt[:-10]
    for name, data in out.items():
        (FILES / name).write_bytes(data)


# ---- cases ------------------------------------------------------------------------
Case = dict[str, Any]
SUITES: dict[str, list[Case]] = {}


def case(
    suite: str,
    cid: str,
    desc: str,
    filename: str,
    data: list[dict[str, Any]],
    policy: dict[str, Any] | None = None,
    ct: str | None = None,
    declared_size: int | None = None,
) -> None:
    inp: dict[str, Any] = {"filename": filename, "content_type": ct, "data": data}
    if declared_size is not None:
        inp["declared_size"] = declared_size
    SUITES.setdefault(suite, []).append(
        {
            "id": f"{suite}/{cid}",
            "description": desc,
            "policy": policy or {"version": "1"},
            "input": inp,
        }
    )


def build_cases() -> None:
    # ---------------- extensions ----------------
    P = pol(allowed=[".pdf", ".png", ".txt", ".gz"], magic=False, content=False, filename=False)
    s = "extensions"
    case(s, "allowed", "allowed extension passes", "a.pdf", PDF, P)
    D = pol(magic=False, content=False, filename=False)  # no extension rules at all
    case(s, "default_blocks_phar", "the built-in list includes .phar", "x.phar", [t("x")], D)
    for ext in (".svc", ".axd", ".mhtml", ".url", ".chm", ".sct", ".jnlp", ".appref-ms", ".adp",
                ".iqy", ".settingcontent-ms", ".xll", ".desktop", ".command", ".apk", ".vhdx",
                ".xlam", ".appinstaller", ".library-ms", ".dmg", ".appimage", ".htc", ".xbl",
                ".rhtml", ".pgif", ".asis", ".pyw", ".zsh", ".wsb", ".xaml", ".xap", ".so",
                ".ocx"):  # fmt: skip
        case(s, f"default_blocks_{ext[1:].replace('-', '_')}", f"the built-in list includes {ext}",
             f"x{ext}", [t("x")], D)  # fmt: skip
    for ext in (".svgz", ".hxt", ".dqy", ".rdp", ".inetloc", ".rpm", ".ear", ".pyz", ".cjs",
                ".fcgi", ".themepack", ".crx", ".accde", ".udl"):  # fmt: skip
        case(s, f"default_blocks_{ext[1:]}", f"the built-in list includes {ext}", f"x{ext}",
             [t("x")], D)  # fmt: skip
    case(s, "dangerous_name_php_ini", "php.ini is blocked by name", "PHP.ini", [t("x")], D)
    case(s, "dangerous_name", ".htaccess is blocked by name", ".htaccess", [t("x")], D)
    case(s, "cut_blocklist", "blocklist cuts at ';'", "shell.php;x", [t("x")], D)
    for i, name in enumerate(("shell.ph\u4e2dp", "shell.\uff50\uff48\uff50", "shell.php\u00a0",
                              "shell%2ephp", "shell%252ephp", " .htaccess", "shell.p hp",
                              "shell.\u1d18\u029c\u1d18", "r\u00e9sum\u00e9.txt")):  # fmt: skip
        case(s, f"stored_form_{i}", f"every stored form of {name!r} is judged", name, [t("x")], D)
    G = pol(allowed=[".png"], magic=False, content=False, filename=False)
    for i, name in enumerate(("x.php\u4e2d.png", "x%2ephp.png", "x.php%2500.png", "a b.c d.png")):
        case(s, f"stored_form_allow_{i}", f"every stored form of {name!r} is judged", name,
             [t("x")], G)  # fmt: skip
    case(s, "double_semicolon", "an inner segment is cut at ';'", "shell.asp;.txt", [t("x")], D)
    A = pol(allowed=[".txt", ".ini"], magic=False, content=False, filename=False)
    case(
        s,
        "allowlist_dangerous_name",
        ".user.ini fails even with .ini allowed",
        ".user.ini",
        [t("x")],
        A,
    )
    case(
        s,
        "default_blocks_php",
        "no rules: the built-in list blocks .php",
        "shell.php",
        [t("<?php ?>")],
        D,
    )
    case(
        s,
        "default_blocks_upper",
        "no rules: the built-in list is case-insensitive",
        "SHELL.PHP",
        [t("x")],
        D,
    )
    case(
        s, "default_allows_txt", "no rules: a harmless extension passes", "notes.txt", [t("hi")], D
    )
    case(
        s,
        "default_double",
        "no rules: double extensions are still checked",
        "a.php.txt",
        [t("x")],
        D,
    )
    case(s, "uppercase", "extension compare is case-insensitive", "A.PDF", PDF, P)
    case(s, "not_allowed", "extension outside the allowlist fails CRITICAL", "a.exe", [t("MZ")], P)
    case(s, "php", "server-side script extension", "shell.php", [t("<?php ?>")], P)
    case(s, "no_extension", "no extension is not in the allowlist", "README", [t("x")], P)
    case(s, "hidden_file", ".bashrc has no extension", ".bashrc", [t("x")], P)
    case(s, "hidden_with_ext", ".hidden.txt has extension .txt", ".hidden.txt", [t("x")], P)
    case(s, "trailing_dot", "trailing dot is ignored (Windows), so this is a.pdf", "a.pdf.", PDF, P)
    case(
        s,
        "trailing_space",
        "trailing space is ignored (Windows), so this is a.pdf",
        "a.pdf ",
        PDF,
        P,
    )
    case(
        s,
        "trailing_dot_other",
        "trailing dot cannot launder a disallowed extension",
        "a.php.",
        [t("x")],
        P,
    )
    case(
        s,
        "trailing_space_other",
        "trailing space cannot launder a disallowed extension",
        "a.php ",
        [t("x")],
        P,
    )
    case(s, "trailing_mixed", "mixed trailing dots and spaces", "a.php. .", [t("x")], P)
    case(s, "double_dangerous_first", "dangerous extension before the last", "a.php.png", PNG, P)
    case(
        s, "double_dangerous_last", "dangerous extension last, not allowlisted", "a.png.php", PNG, P
    )
    case(s, "double_harmless", "multiple harmless extensions", "a.tar.gz", [h("1f8b")], P)
    case(s, "double_upper", "dangerous double extension is case-insensitive", "a.PHP.png", PNG, P)
    case(
        s,
        "double_disabled",
        "double-extension check can be disabled",
        "a.php.png",
        PNG,
        pol(allowed=[".png"], magic=False, content=False, filename=False, double=False),
    )
    case(s, "null_raw", "raw NUL byte in filename", "a.php\u0000.png", PNG, P)
    case(s, "null_percent", "literal %00 in filename", "a.php%00.png", PNG, P)
    case(s, "null_percent_one_pass", "%00 is removed in one pass: %%0000 leaves %00",
         "a.php%%0000.png", PNG, P)  # fmt: skip
    case(
        s,
        "null_disabled",
        "null-byte check can be disabled",
        "a.php%00.png",
        PNG,
        pol(allowed=[".png"], magic=False, content=False, filename=False, null=False),
    )
    case(
        s,
        "path_in_name_uses_basename",
        "extension is taken from the base name",
        "dir/a.pdf",
        PDF,
        P,
    )
    case(s, "backslash_basename", "backslash is a separator", "dir\\a.pdf", PDF, P)
    case(
        s,
        "blocklist_dangerous",
        "blocklist mode includes the built-in dangerous list",
        "a.php",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False, filename=False),
    )
    case(
        s,
        "blocklist_custom",
        "custom blocked extension",
        "a.bak",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False, filename=False),
    )
    case(
        s,
        "blocklist_upper",
        "blocklist is case-insensitive",
        "a.PHP",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False, filename=False),
    )
    case(
        s,
        "blocklist_ok",
        "extension not blocked",
        "a.txt",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False, filename=False),
    )
    case(
        s,
        "blocklist_trailing_dot",
        "trailing dot cannot hide a blocked extension",
        "a.php.",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False),
    )
    case(
        s,
        "blocklist_trailing_space",
        "trailing space cannot hide a blocked extension",
        "x.php ",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False, filename=False),
    )
    case(
        s,
        "blocklist_trailing_mixed",
        "mixed trailing dots and spaces cannot hide a blocked extension",
        "x.php. .",
        [t("x")],
        pol(blocked=[".bak"], magic=False, content=False, filename=False),
    )
    case(s, "kelvin_sign", "non-ASCII lookalike is not folded to ASCII", "a.pdf\u212a", PDF, P)
    case(
        s,
        "extension_dot_added",
        "policy extensions given without a dot are normalised",
        "a.pdf",
        PDF,
        {
            "version": "1",
            "rules": {
                "extensions": {"allowed": ["pdf"]},
                "magic_bytes": {"enabled": False},
                "content": {"check": False},
                "filename": {"check": False},
            },
        },
    )

    # ---------------- filename ----------------
    F = pol(magic=False, content=False)
    s = "filename"
    case(s, "clean", "ordinary name", "report-2024_final.pdf", PDF, F)
    case(s, "with_space", "space is allowed", "my report.pdf", PDF, F)
    case(s, "traversal_unix", "../ prefix", "../a.pdf", PDF, F)
    case(s, "traversal_windows", "..\\ prefix", "..\\a.pdf", PDF, F)
    for name in (".php", ".html", ".phtml"):
        case(
            s,
            f"dot_only{name.replace('.', '_')}",
            f"{name} is a {name} file",
            name,
            [t("<?php ?>")],
        )
    case(s, "traversal_deep", "nested traversal", "a/../../b.pdf", PDF, F)
    case(s, "traversal_encoded", "percent-encoded traversal", "%2e%2e/a.pdf", PDF, F)
    case(
        s,
        "traversal_encoded_upper",
        "percent-encoded traversal, uppercase hex",
        "%2E%2E%2Fa.pdf",
        PDF,
        F,
    )
    for i, name in enumerate(
        (
            "%2e %2e%5ca.pdf",
            ".%2E%5Ca.pdf",
            "%252e%252e%252fa.pdf",
            "%25252E%25252E%25255Ca.pdf",
            "%5c%5chost%5ca.pdf",
            "c%3a%5ca.pdf",
            "%c0%2e%2e%2fa.pdf",
            "report%20final.pdf",
            "100%.pdf",
        )
    ):
        case(s, f"traversal_decoded_{i}", f"percent-decoded forms of {name!r}", name, PDF, F)
    case(s, "traversal_dotdot_name", "consecutive dots in a plain name", "a..b.pdf", PDF, F)
    for i, name in enumerate((". .", ". . .", "a. .b.pdf")):
        case(s, f"dot_space_name_{i}", f"name {name!r}", name, PDF, F)
    case(s, "separator_only", "directory component without ..", "uploads/a.pdf", PDF, F)
    case(s, "absolute_unix", "absolute path", "/etc/passwd", [t("x")], F)
    case(s, "absolute_windows", "absolute windows path", "C:\\Windows\\a.pdf", PDF, F)
    case(s, "dangerous_lt", "angle bracket", "a<b>.pdf", PDF, F)
    case(s, "dangerous_pipe", "pipe", "a|b.pdf", PDF, F)
    case(s, "dangerous_colon", "colon", "a:b.pdf", PDF, F)
    case(s, "dangerous_quote", "double quote", 'a"b.pdf', PDF, F)
    case(s, "dangerous_star_q", "wildcards", "a*b?.pdf", PDF, F)
    case(s, "dangerous_nul", "NUL byte", "a\u0000b.pdf", PDF, F)
    case(s, "newline", "trailing newline is a control character", "a.pdf\n", PDF, F)
    case(s, "newline_inside", "embedded newline", "a\nb.pdf", PDF, F)
    case(s, "tab", "tab is a control character", "a\tb.pdf", PDF, F)
    case(s, "carriage_return", "CRLF (header/log injection)", "a.pdf\r\nX: y", PDF, F)
    case(s, "escape_char", "ESC (terminal escape)", "a\u001b[2J.pdf", PDF, F)
    case(s, "del_char", "DEL (0x7f)", "a\u007f.pdf", PDF, F)
    case(
        s,
        "c1_control",
        "U+0085 (NEL) is a C1 control character",
        "a\u0085.pdf",
        PDF,
        F,
    )
    case(
        s,
        "rtl_override",
        "U+202E reverses how the rest of the name displays",
        "invoice\u202efdp.pdf",
        PDF,
        F,
    )
    case(s, "zero_width_space", "U+200B is invisible", "inv\u200boice.pdf", PDF, F)
    for cp, what in (
        (0x2028, "line separator"),
        (0x0600, "Arabic number sign"),
        (0xE0041, "tag letter"),
        (0x1D173, "musical symbol beam"),
    ):
        case(s, f"format_char_{cp:x}", f"U+{cp:04X} ({what}) is invisible",
             f"inv{chr(cp)}oice.pdf", PDF, F)  # fmt: skip
    case(s, "bidi_isolate", "U+2066 starts a direction isolate", "a\u2066b.pdf", PDF, F)
    case(s, "byte_order_mark", "U+FEFF inside a name is invisible", "\ufeffa.pdf", PDF, F)
    case(
        s,
        "unicode_name",
        "non-ASCII letters are outside the default safe set",
        "résumé.pdf",
        PDF,
        F,
    )
    case(s, "emoji", "emoji", "\U0001f600.pdf", PDF, F)
    case(s, "length_ok_255", "255 bytes is within the default limit", "a" * 251 + ".pdf", PDF, F)
    case(s, "length_256", "256 bytes exceeds the default limit", "a" * 252 + ".pdf", PDF, F)
    case(s, "length_bytes_not_chars", "limit counts UTF-8 bytes (128 x 2 = 256)", "é" * 128, PDF, F)
    case(s, "length_chars_under", "100 two-byte chars = 200 bytes", "é" * 100, PDF, F)
    case(
        s,
        "length_custom",
        "custom max_length counts bytes",
        "abcdefghijk.pdf",
        PDF,
        pol(magic=False, content=False, max_length=10),
    )
    case(s, "leading_dot", "hidden file", ".hidden.pdf", PDF, F)
    case(s, "leading_hyphen", "leading hyphen", "-rf.pdf", PDF, F)
    case(s, "leading_space", "leading space", " a.pdf", PDF, F)
    case(s, "trailing_space_stem", "trailing space before extension", "a .pdf", PDF, F)
    case(s, "trailing_space_name", "trailing space after extension", "a.pdf ", PDF, F)
    case(s, "trailing_dot", "trailing dot", "a.pdf.", PDF, F)
    case(s, "reserved_con", "reserved device name", "CON", [t("x")], F)
    case(
        s, "reserved_lower_ext", "reserved name, lowercase, with extension", "con.txt", [t("x")], F
    )
    case(
        s,
        "reserved_multi_ext",
        "reserved name decided before the first dot",
        "CON.tar.gz",
        [t("x")],
        F,
    )
    case(
        s,
        "reserved_com1_space",
        "trailing spaces are ignored for reserved names",
        "COM1 .txt",
        [t("x")],
        F,
    )
    case(s, "reserved_not", "console is not reserved", "console.txt", [t("x")], F)
    for i, name in enumerate(("WEB~1.CON", "HTACCE~1", "ABCD~123.x", "notes~.txt", "ABCDE~123.x")):
        case(s, f"short_name_{i}", f"short (8.3) name form: {name!r}", name, [t("x")], F)
    case(s, "reserved_lpt9", "LPT9", "LPT9.pdf", PDF, F)
    for name in ("CONIN$", "conout$.txt", "COM0.txt", "lpt0"):
        case(s, f"reserved_{name.split('.')[0].lower().rstrip('$')}", f"{name} is reserved", name,
             [t("x")], F)  # fmt: skip
    case(
        s, "reserved_superscript", "COM with superscript one is a port too", "com\u00b9.pdf", PDF, F
    )
    case(s, "reserved_lpt_superscript", "LPT with superscript three", "LPT\u00b3.txt", [t("x")], F)
    case(s, "reserved_com10", "COM10 is not a device", "COM10.pdf", PDF, F)
    case(s, "empty_name", "empty filename", "", [t("x")], F)
    case(
        s,
        "custom_chars_ok",
        "custom allowed_chars",
        "abc.pdf",
        PDF,
        pol(magic=False, content=False, allowed_chars="abcdefghijklmnopqrstuvwxyz."),
    )
    case(
        s,
        "custom_chars_bad",
        "custom allowed_chars rejects other characters",
        "ab1.pdf",
        PDF,
        pol(magic=False, content=False, allowed_chars="abcdefghijklmnopqrstuvwxyz."),
    )
    case(
        s,
        "custom_chars_hyphen",
        "allowed_chars is a literal set (hyphen is not a range)",
        "a-c.pdf",
        PDF,
        pol(magic=False, content=False, allowed_chars="a-c.pdf"),
    )
    case(
        s,
        "check_off",
        "filename checks can be switched off",
        "../a b*.pdf",
        PDF,
        pol(magic=False, content=False, filename=False),
    )

    # ---------------- file_size ----------------
    s = "file_size"
    SZ = pol(size="1KB", magic=False, content=False, filename=False)
    case(s, "under", "under the limit", "a.bin", [rep("41", 100)], SZ)
    case(s, "exact", "exactly at the limit passes", "a.bin", [rep("41", 1024)], SZ)
    case(s, "over_by_one", "one byte over fails HIGH", "a.bin", [rep("41", 1025)], SZ)
    case(s, "empty", "empty file fails HIGH", "a.bin", [], SZ)
    case(
        s,
        "decimal_units",
        "1.5KB = 1536 bytes (ok)",
        "a.bin",
        [rep("41", 1536)],
        pol(size="1.5KB", magic=False, content=False, filename=False),
    )
    case(
        s,
        "decimal_units_over",
        "1.5KB = 1536 bytes (over)",
        "a.bin",
        [rep("41", 1537)],
        pol(size="1.5KB", magic=False, content=False, filename=False),
    )
    case(
        s,
        "lowercase_unit",
        "units are case-insensitive",
        "a.bin",
        [rep("41", 2048)],
        pol(size="2kb", magic=False, content=False, filename=False),
    )
    case(
        s,
        "plain_integer",
        "bare integer is bytes",
        "a.bin",
        [rep("41", 11)],
        pol(size=10, magic=False, content=False, filename=False),
    )
    case(
        s,
        "string_integer",
        "bare integer string is bytes",
        "a.bin",
        [rep("41", 10)],
        pol(size="10", magic=False, content=False, filename=False),
    )
    case(
        s,
        "megabytes",
        "1MB limit with a 1MB file",
        "a.bin",
        [rep("41", 1024 * 1024)],
        pol(size="1MB", magic=False, content=False, filename=False),
    )
    case(
        s,
        "declared_larger",
        "input larger than what was loaded fails the size check",
        "a.bin",
        [rep("41", 10)],
        SZ,
        declared_size=5000,
    )
    # The largest limit a policy may set (limits.max_size_setting, 2^53 bytes).
    case(
        s,
        "largest_setting",
        "file_size.max at limits.max_size_setting (8388608GB) is valid; a small file passes",
        "a.bin",
        [rep("41", 10)],
        pol(size="8388608GB", magic=False, content=False, filename=False),
    )
    # No file_size section: the 10 MB default applies.
    D = pol(magic=False, content=False, filename=False)
    ten_mb = 10 * 1024 * 1024
    case(s, "default_exact", "no limit set: exactly 10 MB passes", "a.bin", [rep("41", ten_mb)], D)
    case(
        s,
        "default_over",
        "no limit set: one byte over 10 MB fails",
        "a.bin",
        [rep("41", 10)],
        D,
        declared_size=ten_mb + 1,
    )
    case(s, "default_empty", "no limit set: an empty file fails", "a.bin", [], D)

    # ---------------- magic_bytes ----------------
    M = pol(magic=True, content=False, filename=False)
    s = "magic_bytes"
    MSVG = pol(allowed=[".svg"], content=False, filename=False)  # .svg is on the dangerous list
    case(s, "png_ok", "PNG signature", "a.png", PNG, M)
    RS = pol(magic=True, require_sig=True, content=False, filename=False)
    case(
        s,
        "require_sig_txt",
        "require_signature: .txt has none, so it fails",
        "a.txt",
        [t("hi")],
        RS,
    )
    case(s, "require_sig_no_ext", "require_signature: no extension fails", "README", [t("hi")], RS)
    case(s, "require_sig_png", "require_signature: a real PNG passes", "a.png", PNG, RS)
    case(
        s,
        "require_sig_spoofed",
        "require_signature: PHP named .png still fails",
        "a.png",
        [t("<?php")],
        RS,
    )
    case(
        s, "png_spoofed_php", "PHP code named .png", "a.png", [t("<?php system($_GET['c']); ?>")], M
    )
    case(s, "png_is_jpeg", "JPEG named .png (reports actual type)", "a.png", JPG, M)
    case(s, "jpg_ok", "JPEG signature (.jpg)", "a.jpg", JPG, M)
    case(s, "jpeg_ok", "JPEG signature (.jpeg)", "a.jpeg", JPG, M)
    case(s, "gif87", "GIF87a", "a.gif", [t("GIF87a"), rep("00", 8)], M)
    case(s, "gif89", "GIF89a", "a.gif", GIF, M)
    case(s, "pdf_ok", "PDF signature", "a.pdf", PDF, M)
    case(s, "pdf_wrong", "text named .pdf", "a.pdf", [t("hello")], M)
    case(s, "zip_ok", "ZIP local header", "a.zip", [t("PK\u0003\u0004"), rep("00", 20)], M)
    case(s, "docx_ok", "docx is a ZIP", "a.docx", [t("PK\u0003\u0004"), rep("00", 20)], M)
    case(s, "gz_ok", "gzip", "a.gz", [h("1f8b08"), rep("00", 8)], M)
    case(
        s,
        "tar_ok",
        "tar signature at offset 257",
        "a.tar",
        [rep("00", 257), t("ustar"), rep("00", 20)],
        M,
    )
    case(s, "tar_wrong", "tar without signature", "a.tar", [rep("00", 300)], M)
    case(
        s,
        "webp_ok",
        "RIFF....WEBP",
        "a.webp",
        [t("RIFF"), h("10000000"), t("WEBP"), rep("00", 8)],
        M,
    )
    case(
        s,
        "webp_is_wave",
        "RIFF container with the wrong form type",
        "a.webp",
        [t("RIFF"), h("10000000"), t("WAVE"), rep("00", 8)],
        M,
    )
    case(
        s, "wav_ok", "RIFF....WAVE", "a.wav", [t("RIFF"), h("10000000"), t("WAVE"), rep("00", 8)], M
    )
    case(
        s,
        "wav_is_avi",
        "AVI named .wav",
        "a.wav",
        [t("RIFF"), h("10000000"), t("AVI "), rep("00", 8)],
        M,
    )
    case(
        s,
        "avi_ok",
        "RIFF....AVI<space>",
        "a.avi",
        [t("RIFF"), h("10000000"), t("AVI "), rep("00", 8)],
        M,
    )
    case(s, "riff_short", "RIFF header too short for a form type", "a.webp", [t("RIFF")], M)
    case(s, "mp4_ok", "ftyp at offset 4", "a.mp4", [h("00000018"), t("ftypmp42"), rep("00", 8)], M)
    case(s, "mp3_id3", "MP3 with ID3", "a.mp3", [t("ID3"), rep("00", 16)], M)
    case(s, "mp3_frame", "MP3 frame sync", "a.mp3", [h("fffb"), rep("00", 16)], M)
    case(
        s,
        "svg_tag",
        "SVG starting with <svg",
        "a.svg",
        [t("<svg xmlns='http://www.w3.org/2000/svg'/>")],
        MSVG,
    )
    case(s, "svg_xml", "SVG starting with <?xml", "a.svg", [t("<?xml version='1.0'?><svg/>")], MSVG)
    case(s, "svg_wrong", "SVG without a signature", "a.svg", [t("  <svg/>")], MSVG)
    case(s, "ico_ok", "ICO", "a.ico", [h("00000100"), rep("00", 8)], M)
    case(s, "empty", "empty file has no signature", "a.png", [], M)
    case(s, "unknown_ext", "unknown extension passes with a LOW note", "a.xyz", [t("anything")], M)
    case(s, "no_ext", "no extension passes with a LOW note", "README", [t("anything")], M)
    case(s, "upper_ext", "extension lookup is case-insensitive", "A.PNG", PNG, M)
    case(
        s,
        "trailing_dot_still_checked",
        "trailing dot does not skip the signature check",
        "a.png.",
        [t("<?php ?>")],
        M,
    )
    case(
        s,
        "trailing_space_still_checked",
        "trailing space does not skip the signature check",
        "a.png ",
        [t("<?php ?>")],
        M,
    )
    case(
        s,
        "disabled",
        "magic-byte check can be disabled",
        "a.png",
        [t("<?php ?>")],
        pol(magic=False, content=False, filename=False),
    )

    # ---------------- content_type ----------------
    CT = pol(ct=["application/pdf", "image/png"], magic=False, content=False, filename=False)
    s = "content_type"
    case(
        s,
        "none_given",
        "no header with an allowlist: cannot be in it, fails HIGH",
        "a.pdf",
        PDF,
        CT,
    )
    case(
        s, "allowed_match", "allowed and matches extension", "a.pdf", PDF, CT, ct="application/pdf"
    )
    case(s, "not_allowed", "outside the allowlist fails HIGH", "a.pdf", PDF, CT, ct="text/html")
    case(
        s,
        "params_stripped",
        "parameters are ignored",
        "a.pdf",
        PDF,
        CT,
        ct="application/pdf; charset=binary",
    )
    case(s, "case_insensitive", "type is case-insensitive", "a.pdf", PDF, CT, ct="Application/PDF")
    case(
        s,
        "whitespace_trimmed",
        "spaces and tabs around the type are trimmed",
        "a.pdf",
        PDF,
        CT,
        ct=" \tapplication/pdf\t ",
    )
    case(
        s,
        "ext_mismatch",
        "allowed type but wrong for the extension (MEDIUM)",
        "a.png",
        PNG,
        CT,
        ct="application/pdf",
    )
    case(
        s,
        "unknown_ext_no_xref",
        "extension without a MIME mapping gets no cross-check",
        "a.xyz",
        [t("x")],
        CT,
        ct="image/png",
    )
    case(
        s,
        "no_allowlist_match",
        "no allowlist configured: only the cross-check runs",
        "a.pdf",
        PDF,
        pol(magic=False, content=False, filename=False),
        ct="application/pdf",
    )
    case(
        s,
        "no_allowlist_mismatch",
        "no allowlist configured: mismatch is MEDIUM",
        "a.pdf",
        PDF,
        pol(magic=False, content=False, filename=False),
        ct="image/png",
    )
    case(
        s,
        "docx_type",
        "docx MIME type",
        "a.docx",
        [t("PK\u0003\u0004")],
        pol(magic=False, content=False, filename=False),
        ct="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    case(
        s,
        "bmp_alt_type",
        "bmp has two accepted types",
        "a.bmp",
        [t("BM")],
        pol(magic=False, content=False, filename=False),
        ct="image/x-ms-bmp",
    )

    # ---------------- content: active content (opt-in) ----------------
    s = "content_active"
    AC = pol(allowed=[".pdf", ".txt"], magic=False, filename=False, active=True)

    def pdf_doc(*objs: bytes, **kw: Any) -> list[dict[str, Any]]:
        return [h(build_pdf(*objs, **kw).hex())]

    js = b"<</S/JavaScript/JS(app.alert(1))>>"
    pdf_listed_free = build_pdf(js, catalog=b"/OpenAction 3 0 R")
    pdf_listed_free = pdf_listed_free.replace(
        b"\x01" + pdf_listed_free.index(b"3 0 obj").to_bytes(4, "big") + b"\x00", b"\x00" * 6
    )
    pdf_not_listed = build_pdf(catalog=b"/OpenAction 9 0 R")
    at = pdf_not_listed.rindex(b"startxref")
    pdf_not_listed = pdf_not_listed[:at] + b"9 0 obj\n" + js + b"\nendobj\n" + pdf_not_listed[at:]
    for cid, desc, data in [
        ("pdf_clean", "a plain PDF passes", pdf_doc()),
        (
            "pdf_javascript",
            "OpenAction running JavaScript",
            pdf_doc(js, catalog=b"/OpenAction 3 0 R"),
        ),
        ("pdf_launch", "a launch action", pdf_doc(b"<</S/Launch/F(cmd.exe)>>")),
        (
            "pdf_embedded_file",
            "an embedded file",
            pdf_doc(b"<</Type/EmbeddedFile/Length 0>>stream\n\nendstream"),
        ),
        ("pdf_hex_escaped_name", "/J#61vaScript is /JavaScript", pdf_doc(b"<</S/J#61vaScript>>")),
        (
            "pdf_objstm_javascript",
            "JavaScript only inside a compressed object stream",
            pdf_doc(packed=(js,)),
        ),
        (
            "pdf_objstm_filter_reference",
            "an object stream whose /Filter is another object",
            pdf_doc(b"/FlateDecode", packed=(js,), objstm_filter=b" 3 0 R"),
        ),
        (
            "pdf_objstm_bare_cr",
            "an object stream after 'stream' and a lone CR (damaged)",
            [h(build_pdf(packed=(js,)).replace(b">>stream\n", b">>stream\r", 1).hex())],
        ),
        (
            "pdf_objstm_unreadable",
            "LZW, which the check does not decode, fails closed",
            pdf_doc(packed=(b"<<>>",), objstm_filter=b"/LZWDecode", encode=lambda b: b),
        ),
        (
            "pdf_objstm_untyped",
            "JavaScript in an object stream without /Type /ObjStm",
            [h(build_pdf(packed=(js,)).replace(b"/Type/ObjStm", b"", 1).hex())],
        ),
        (
            "pdf_size_after_comment",
            "a /Size over 100,000 after a comment is read",
            [h(build_pdf().replace(b"/Size ", b"/Size%c\n2000000 %", 1).hex())],
        ),
        (
            "pdf_unterminated_string",
            "a literal string that never closes fails closed",
            [h(build_pdf(b"[(" + b"\\(" * 100 + b"]").hex())],
        ),
        (
            "pdf_index_not_integers",
            "an /Index array holding a string",
            pdf_doc(b"<</Index[(a) 0 5]>>"),
        ),
        ("pdf_index_comment_ok", "a comment inside an /Index", pdf_doc(b"<</Index[0 %c\n5]>>")),
        (
            "pdf_leading_zeros_ok",
            "a /Length and an /Index count with 5,000 leading zeros",
            pdf_doc(
                b"<</Length " + b"0" * 5000 + b"5>>stream\nhello\nendstream",
                b"<</Index[0 " + b"0" * 5000 + b"5]>>",
            ),
        ),
        ("pdf_open_bracket_at_end", "a '[' still open at the end", [h((build_pdf() + b"[").hex())]),
        (
            "pdf_comment_before_endstream",
            "a comment between stream data of known length and endstream",
            pdf_doc(b"<</Length 0>>stream\n%c\nendstream"),
        ),
        (
            "pdf_comment_wrapped_values",
            "values between comments that look like stream keywords are still values",
            pdf_doc(b"[ %stream\n" + b"0 " * 20 + b"\n%endstream\n]"),
        ),
        (
            "pdf_encrypted",
            "an encrypted PDF fails closed",
            pdf_doc(b"<</Filter/Standard/V 1/R 2/O(x)/U(x)/P -1>>", trailer=b"/Encrypt 3 0 R"),
        ),
        (
            "pdf_object_listed_free",
            "an object the cross-reference stream lists as free",
            [h(pdf_listed_free.hex())],
        ),
        (
            "pdf_object_not_listed",
            "an object numbered beyond the cross-reference data's /Size",
            [h(pdf_not_listed.hex())],
        ),
        (
            "pdf_no_xref",
            "a PDF with no cross-reference data cannot be read",
            [t("%PDF-1.7\n1 0 obj\n<</Type/Catalog>>\nendobj\n%%EOF\n")],
        ),
        (
            "pdf_lzw_escaped_name",
            "an object stream filter spelled /LZW#44ecode is LZW",
            pdf_doc(packed=(b"<<>>",), objstm_filter=b"/LZW#44ecode", encode=lambda b: b),
        ),
        (
            "pdf_associated_file",
            "a file specification with /EF reached through /AF",
            pdf_doc(
                b"<</Type/Filespec/F(a.txt)/EF<</F 4 0 R>>>>",
                b"<</Length 1>>stream\nx\nendstream",
                catalog=b"/AF[3 0 R]",
            ),
        ),
        (
            "pdf_submit_form",
            "an action that submits form data",
            pdf_doc(b"<</S/SubmitForm/F(https://example.invalid/)>>", catalog=b"/OpenAction 3 0 R"),
        ),
        (
            "pdf_uri_link_ok",
            "a link to a web address is not active content",
            pdf_doc(b"<</S/URI/URI(https://example.com/)>>", catalog=b"/OpenAction 3 0 R"),
        ),
        (
            "pdf_lookalike_names",
            "/JSON and /Launcher are not active names",
            pdf_doc(catalog=b"/JSON 1/Launcher 2"),
        ),
    ]:
        case(s, cid, desc, "a.pdf", data, AC)
    # Files that read as two kinds of document, and a ZIP of PDFs that is only a ZIP.
    ACK = pol(allowed=[".rtf", ".docx", ".zip"], magic=False, filename=False, active=True)
    mini_types = b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
    pkg = [("[Content_Types].xml", mini_types), ("word/document.xml", b"<w/>")]
    first_pdf = build_pdf()
    polyglot = io.BytesIO()
    with zipfile.ZipFile(polyglot, "w", zipfile.ZIP_STORED) as zf:
        for name, body in [("a.pdf", first_pdf), *pkg]:
            zf.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), body)
        zf.comment = first_pdf[first_pdf.rindex(b"startxref") :]
    padded = io.BytesIO()
    with zipfile.ZipFile(padded, "w", zipfile.ZIP_STORED) as zf:
        for name, body in [("a.pdf", first_pdf), *pkg]:
            zf.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), body)
        offset = int(first_pdf[first_pdf.rindex(b"startxref") + 9 :].split()[0])
        zf.comment = b"startxref\n%030d\n%%%%EOF\n" % offset
    big_pdf = build_pdf(b"<</A (" + b"x" * 500 + b")>>")
    for cid, desc, name, data in (
        ("zip_package_named_rtf", "an Office package named .rtf reads as RTF and ZIP",
         "report.rtf", make_zip(pkg)),
        ("package_that_is_a_pdf", "an Office package whose first entry is a PDF a reader finds",
         "report.docx", polyglot.getvalue()),
        ("package_that_is_a_pdf_padded", "as above, the startxref offset zero-padded to 30 digits",
         "report.docx", padded.getvalue()),
        ("zip_of_stored_pdfs_ok", "a ZIP of stored PDFs is judged as a ZIP, the PDFs inside it",
         "papers.zip", make_zip([("a.pdf", first_pdf), ("b.pdf", big_pdf)], compress=False)),
    ):  # fmt: skip
        case(s, cid, desc, name, [h(data.hex())], ACK)
    case(
        s,
        "pdf_named_txt",
        "a PDF named .txt is found by its header",
        "a.txt",
        pdf_doc(js),
        AC,
    )
    case(
        s,
        "off_by_default",
        "without the option nothing is reported",
        "a.pdf",
        pdf_doc(js),
        pol(allowed=[".pdf"], magic=False, filename=False),
    )

    # Office, OpenDocument, RTF and legacy binary Office (same option).
    AO = pol(
        allowed=[".docx", ".xlsx", ".odt", ".rtf", ".doc", ".zip"],
        magic=False,
        filename=False,
        active=True,
    )
    ctypes = (
        b'<Types><Override PartName="/word/document.xml" ContentType="application/'
        b'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
    )
    wns = b' xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    body = b"<w:document" + wns + b"><w:body><w:p/></w:body></w:document>"

    def ooxml(
        *extra: tuple[str, bytes], types: bytes = ctypes, doc: bytes = body
    ) -> list[dict[str, Any]]:
        return [
            h(make_zip([("[Content_Types].xml", types), ("word/document.xml", doc), *extra]).hex())
        ]

    template_rel = (
        b"<Relationships><Relationship Id='r1' TargetMode='External' "
        b"Target='https://example.invalid/t.dotm' Type='http://schemas.openxmlformats.org/"
        b"officeDocument/2006/relationships/attachedTemplate'/></Relationships>"
    )
    dde_doc = (
        b"<w:document" + wns + b"><w:body><w:p><w:r><w:instrText> DD</w:instrText></w:r><w:r>"
        b'<w:instrText>EAUTO c:\\x.exe "a"</w:instrText></w:r></w:p></w:body></w:document>'
    )
    odt = [
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        (
            "content.xml",
            b'<office:document-content xmlns:office="urn:oasis:names:tc:'
            b'opendocument:xmlns:office:1.0"/>',
        ),
    ]
    case(s, "docx_clean", "a plain Office document passes", "a.docx", ooxml(), AO)
    case(
        s,
        "docx_macro_project",
        "vbaProject.bin in any case",
        "a.docx",
        ooxml(("word/VBAProject.bin", b"x")),
        AO,
    )
    case(
        s,
        "docx_over_ratio_not_read",
        "a package over the ratio limit is not read: archive_bomb fails it, not active_content",
        "a.docx",
        ooxml(("word/vbaProject.bin", b"x"), ("pad.xml", b" " * 200_000)),
        AO,
    )
    ms_rels = b"http://schemas.microsoft.com/office/2006/relationships/"
    for kind in (
        b"vbaProject",
        b"wordVbaData",
        b"xlMacrosheet",
        b"xlIntlMacrosheet",
        b"dialogsheet",
        b"attachedToolbars",
        b"vbaProjectSignature",
    ):
        rel = b"<Relationships><Relationship Id='r1' Target='m/x.bin' Type='" + ms_rels + kind
        case(s, f"macro_relationship_{kind.decode().lower()}", f"a {kind.decode()} relationship, "
             "whatever the part is called", "a.docx",
             ooxml(("word/_rels/document.xml.rels", rel + b"'/></Relationships>"),
                   ("word/m/x.bin", b"x")), AO)  # fmt: skip
    for cid, spelled, what in (
        ("relationship_type_query", b"vbaProject?x=1", "a query"),
        ("relationship_type_fragment", b"vbaProject#x", "a fragment"),
        ("relationship_type_slash", b"vbaProject/", "a trailing slash"),
        ("relationship_type_percent", b"vba%50roject", "percent-encoding"),
        ("relationship_type_case", b"VBAPROJECT", "another case"),
    ):
        rel = b"<Relationships><Relationship Id='r1' Target='m/x.bin' Type='" + ms_rels + spelled
        case(s, cid, f"a vbaProject relationship type written with {what}", "a.docx",
             ooxml(("word/_rels/document.xml.rels", rel + b"'/></Relationships>"),
                   ("word/m/x.bin", b"x")), AO)  # fmt: skip
    rel = b"<Relationships><Relationship Id='r1' Target='m/x.bin' TYPE='" + ms_rels + b"vbaProject"
    case(s, "relationship_type_attribute_case", "a TYPE attribute cannot be judged", "a.docx",
         ooxml(("word/_rels/document.xml.rels", rel + b"'/></Relationships>"),
               ("word/m/x.bin", b"x")), AO)  # fmt: skip
    rel = (
        b"<Relationships><Relationship Id='r1' Target='c/c.xml' Type='"
        + ms_rels
        + b"ui/extensibility"
    )
    case(s, "relationship_customui_ok", "a ribbon customisation relationship passes", "a.docx",
         ooxml(("_rels/.rels", rel + b"'/></Relationships>"), ("c/c.xml", b"<customUI/>")),
         AO)  # fmt: skip
    for cid, ctype in (
        ("vba_content_type", b"application/vnd.ms-office.vbaProject"),
        ("macrosheet_content_type", b"application/vnd.ms-excel.macrosheet+xml"),
        ("intlmacrosheet_content_type", b"application/vnd.ms-excel.intlmacrosheet+xml"),
    ):
        typed = ctypes.replace(
            b"</Types>", b'<Default Extension="bin" ContentType="' + ctype + b'"/></Types>'
        )
        case(s, cid, f"content type {ctype.decode()}, whatever the part is called", "a.docx",
             ooxml(("word/m/x.bin", b"<m/>"), types=typed), AO)  # fmt: skip
    case(s, "ooxml_part_in_pieces", "a part stored in interleaved pieces", "a.docx",
         ooxml(("word/x.xml/[0].piece", b"<a>"), ("word/x.xml/[1].last.piece", b"</a>")),
         AO)  # fmt: skip
    pieces = [h(make_zip([("[Content_Types].xml/[0].last.piece", ctypes),
                          ("word/document.xml", body)]).hex())]  # fmt: skip
    case(s, "ooxml_content_types_in_pieces", "[Content_Types].xml stored in pieces", "a.zip",
         pieces, AO)  # fmt: skip
    case(s, "ooxml_piece_lookalike_ok", "a name that only looks like a piece", "a.docx",
         ooxml(("word/[0].piece.xml", b"<a/>")), AO)  # fmt: skip
    off_rels = b"http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    for cid, kind in (("control", off_rels + b"control"),
                      ("control_binary", ms_rels + b"activeXControlBinary"),
                      ("ctrlprop_ok", off_rels + b"ctrlProp")):  # fmt: skip
        rel = b"<Relationships><Relationship Id='r1' Target='c/c1.xml' Type='" + kind
        case(s, f"control_relationship_{cid}", f"a {kind.rsplit(b'/', 1)[1].decode()} "
             "relationship, whatever the part is called", "a.docx",
             ooxml(("word/_rels/document.xml.rels", rel + b"'/></Relationships>"),
                   ("word/c/c1.xml", b"<c/>")), AO)  # fmt: skip
    typed = ctypes.replace(b"</Types>", b'<Override PartName="/word/c/c1.xml" ContentType='
                           b'"application/vnd.ms-office.activeX+xml"/></Types>')  # fmt: skip
    case(s, "control_content_type", "an ActiveX content type, whatever the part is called",
         "a.docx", ooxml(("word/c/c1.xml", b"<c/>"), types=typed), AO)  # fmt: skip
    ocx = b'<q:ocx xmlns:q="http://schemas.microsoft.com/office/2006/activeX"/>'
    case(s, "control_ocx_element", "an ocx element in the ActiveX namespace, in any part",
         "a.docx", ooxml(("word/c/c1.xml", ocx)), AO)  # fmt: skip
    case(s, "control_ocx_other_namespace_ok", "an ocx element in no namespace is not a control",
         "a.docx", ooxml(("word/c/c1.xml", b"<ocx/>")), AO)  # fmt: skip
    case(s, "macrosheets_folder", "a part in a macrosheets folder", "a.docx",
         ooxml(("xl/macrosheets/sheet1.xml", b"<m/>")), AO)  # fmt: skip
    case(
        s,
        "docx_macro_content_type",
        "macro-enabled content type",
        "a.docx",
        ooxml(
            types=ctypes.replace(
                b"wordprocessingml.document.main", b"ms-word.document.macroEnabled.main"
            )
        ),
        AO,
    )
    case(
        s,
        "docx_ole_object",
        "embedded OLE object",
        "a.docx",
        ooxml(("word/embeddings/oleObject1.bin", b"x")),
        AO,
    )
    case(
        s,
        "docx_remote_template",
        "template fetched from elsewhere",
        "a.docx",
        ooxml(("word/_rels/settings.xml.rels", template_rel)),
        AO,
    )
    case(s, "docx_dde_split", "a DDE field split across runs", "a.docx", ooxml(doc=dde_doc), AO)
    xns = wns.replace(b"xmlns:w", b"xmlns:x")
    wdoc = b"<w:document" + wns + b"><w:r><w:instrText>%s</w:instrText></w:r></w:document>"
    xdoc = (
        b"<x:document" + xns + b"><x:r><x:instrText>DDE c:\\x.exe</x:instrText></x:r></x:document>"
    )
    remote_ref = template_rel.replace(b"External", b"Extern&#97;l")

    def fields(*codes: bytes) -> bytes:
        begin, end = (b'<w:r><w:fldChar w:fldCharType="%s"/></w:r>' % t for t in (b"begin", b"end"))
        runs = b"".join(
            begin + b"<w:r><w:instrText>%s</w:instrText></w:r>" % c + end for c in codes
        )
        return b"<w:document" + wns + b"><w:body><w:p>" + runs + b"</w:p></w:body></w:document>"

    for cid, desc, data in [
        ("docx_dde_char_ref", "DDE spelled with a reference", ooxml(doc=wdoc % b"D&#68;E x")),
        ("docx_dde_other_prefix", "DDE under another prefix", ooxml(doc=xdoc)),
        (
            "docx_dde_main_part_elsewhere",
            "DDE in a main part found by its content type, outside word/",
            ooxml(
                ("doc/main.dat", xdoc),
                types=ctypes.replace(b"/word/document.xml", b"/doc/main.dat"),
            ),
        ),
        (
            "docx_remote_template_char_ref",
            "TargetMode spelled with a reference",
            ooxml(("word/_rels/settings.xml.rels", remote_ref)),
        ),
        (
            "docx_part_with_dtd",
            "a part with a DTD fails",
            ooxml(doc=b'<!DOCTYPE d [<!ENTITY e "x">]><d>&e;</d>'),
        ),
        (
            "docx_dde_after_another_field",
            "a DDE field after a PAGE field is judged on its own",
            ooxml(doc=fields(b"PAGE", b"DDEAUTO c:\\x.exe")),
        ),
        (
            "docx_dde_split_in_one_field",
            "DD and EAUTO in two runs of one field",
            ooxml(doc=fields(b" DD</w:instrText></w:r><w:r><w:instrText>EAUTO x")),
        ),
        (
            "docx_dde_lookalike",
            "DDE plus more letters is not a field",
            ooxml(doc=wdoc % b" DDEXPORT"),
        ),
    ]:
        case(s, cid, desc, "a.docx", data, AO)
    case(
        s,
        "odt_with_office_marker",
        "an OpenDocument Basic macro in a package that also has [Content_Types].xml",
        "a.odt",
        [
            h(
                make_zip(
                    [*odt, ("[Content_Types].xml", ctypes), ("Basic/Standard/Module1.xml", b"<m/>")]
                ).hex()
            )
        ],
        AO,
    )
    case(
        s,
        "odt_basic_macro",
        "OpenDocument Basic macro",
        "a.odt",
        [h(make_zip([*odt, ("Basic/Standard/Module1.xml", b"x")]).hex())],
        AO,
    )
    case(s, "odt_clean", "a plain OpenDocument file passes", "a.odt", [h(make_zip(odt).hex())], AO)
    manifest_only = [("META-INF//manifest.xml", b"<manifest/>"), ("content.xml", b"<d/>")]
    for cid, desc, entries in (
        ("odt_dot_slash_basic", "an OpenDocument Basic folder spelled ./Basic/",
         [*odt, ("./Basic/Standard/Module1.xml", b"<m/>")]),
        ("odt_manifest_double_slash", "a manifest at META-INF//manifest.xml marks OpenDocument",
         [*manifest_only, ("Basic/Standard/Module1.xml", b"<m/>")]),
    ):  # fmt: skip
        case(s, cid, desc, "a.odt", [h(make_zip(entries).hex())], AO)
    flat_ns = (
        b'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        b'xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0"'
    )
    flat_macro = (
        b'<?xml version="1.0"?><office:document ' + flat_ns + b"><office:scripts>"
        b'<office:script script:language="ooo:Basic"><ooo:libraries xmlns:ooo="http://openoffice'
        b'.org/2004/office"><ooo:library-embedded/></ooo:libraries></office:script>'
        b"</office:scripts><office:body/></office:document>"
    )
    flat_holders = flat_macro.replace(b"<ooo:library-embedded/>", b"")
    flat_binding = (
        b"<office:document " + flat_ns + b"><office:scripts><office:event-listeners>"
        b"<script:event-listener/></office:event-listeners></office:scripts><office:body/>"
        b"</office:document>"
    )
    flat_clean = (
        b'<?xml version="1.0"?><office:document ' + flat_ns + b"><office:body/></office:document>"
    )
    for cid, desc, data in (
        ("flat_odf_scripts", "a flat OpenDocument file with Basic scripts, named .txt", flat_macro),
        ("flat_odf_clean_ok", "a flat OpenDocument file without scripts, named .txt", flat_clean),
        ("flat_odf_empty_holders_ok", "the empty script holders of a file without macros",
         flat_holders),
        ("flat_odf_binding", "an event binding in a flat OpenDocument file", flat_binding),
    ):  # fmt: skip
        case(s, cid, desc, "a.txt", [h(data.hex())],
             pol(allowed=[".txt"], magic=False, filename=False, active=True))  # fmt: skip
    odf_content = flat_binding.replace(b"office:document ", b"office:document-content ").replace(
        b"</office:document>", b"</office:document-content>"
    )
    for cid, desc, part in (
        ("odf_part_binding", "an event binding in a package part", odf_content),
        ("odf_part_empty_scripts_ok", "an empty office:scripts in a package part",
         odf_content.replace(b"<office:event-listeners><script:event-listener/>"
                             b"</office:event-listeners>", b"")),
        ("odf_part_unreadable", "a package part that is not well-formed", b"<a><b></a>"),
    ):  # fmt: skip
        case(s, cid, desc, "a.odt", [h(make_zip([*odt, ("styles.xml", part)]).hex())], AO)
    case(
        s,
        "zip_not_a_document",
        "an ordinary zip with a Scripts folder gets no active_content",
        "a.zip",
        [h(make_zip([("Scripts/run.txt", b"x")]).hex())],
        AO,
    )
    case(
        s,
        "rtf_object",
        "RTF embedding an object",
        "a.rtf",
        [t("{\\rtf1{\\object\\objemb{\\*\\objdata 01}}}")],
        AO,
    )
    case(s, "rtf_clean", "plain RTF passes", "a.rtf", [t("{\\rtf1\\ansi Hello \\b bold\\b0.}")], AO)
    rtf_obj = b"1{\\object\\objemb{\\*\\objdata 01}}}"
    for cid, start, what in (
        ("rtf_chunk_short_header", b"{\\rt", "starting {\\rt"),
        ("rtf_chunk_leading_space", b" \r\n{\\rtf", "after white space"),
        ("rtf_chunk_bom", b"\xef\xbb\xbf{\\rt", "after a UTF-8 BOM"),
        ("rtf_chunk_long_space", b" " * 40_000 + b"{\\rt", "after 40,000 spaces"),
    ):
        case(s, cid, f"an RTF part with an object, {what}", "a.docx",
             ooxml(("word/afchunk.dat", start + rtf_obj)), AO)  # fmt: skip
    case(s, "rtf_chunk_not_rtf_ok", "a part starting {\\r1 is not RTF", "a.docx",
         ooxml(("word/afchunk.dat", b"{\\r" + rtf_obj)), AO)  # fmt: skip
    pdf_js = build_pdf(b"<</S/JavaScript/JS(x)>>")
    case(
        s,
        "docx_embedded_pdf_js",
        "a PDF with JavaScript embedded in an Office file",
        "a.docx",
        ooxml(("word/embeddings/r.pdf", pdf_js)),
        AO,
    )
    case(
        s,
        "docx_embedded_macro_workbook",
        "an embedded workbook with a macro project, under an image name",
        "a.docx",
        ooxml(
            (
                "word/media/image1.png.bin",
                make_zip([("[Content_Types].xml", ctypes), ("xl/vbaProject.bin", b"x")]),
            )
        ),
        AO,
    )
    case(
        s,
        "zip_holding_active_pdf",
        "an ordinary zip holding a PDF with JavaScript",
        "a.zip",
        [h(make_zip([("r.pdf", pdf_js)]).hex())],
        AO,
    )
    case(
        s,
        "zip_holding_clean_docx",
        "an ordinary zip holding a clean Office file",
        "a.zip",
        [
            h(
                make_zip(
                    [
                        (
                            "a.docx",
                            make_zip(
                                [("[Content_Types].xml", ctypes), ("word/document.xml", body)]
                            ),
                        )
                    ]
                ).hex()
            )
        ],
        AO,
    )
    case(
        s,
        "legacy_doc",
        "OLE compound file cannot be checked",
        "a.doc",
        [h("d0cf11e0a1b11ae1" + "00" * 504)],
        AO,
    )

    # ---------------- content: CSV formulas (opt-in) ----------------
    s = "content_csv"
    CF = pol(
        allowed=[".csv", ".tsv", ".txt"],
        magic=False,
        filename=False,
        content_opts={"block_csv_formulas": True},
    )
    case(
        s, "dde_payload", "=cmd DDE payload", "a.csv", [t("name,total\n=cmd|' /C calc'!A0,1\n")], CF
    )
    case(
        s,
        "minus_formula",
        "a sign followed by a formula",
        "a.csv",
        [t("a,-2+3+cmd|' /C calc'!A0\n")],
        CF,
    )
    case(
        s,
        "quoted_hyperlink",
        "a quoted =HYPERLINK cell",
        "a.csv",
        [t('a,"=HYPERLINK(""http://x"",""y"")"\n')],
        CF,
    )
    case(s, "semicolon_cell", "a cell after ';'", "a.csv", [t("a;=1+1\n")], CF)
    case(s, "bare_cr_row", "a bare CR starts a row", "a.csv", [t("a,b\r=1+1\n")], CF)
    case(
        s,
        "fullwidth_equals",
        "full-width equals sign",
        "a.csv",
        [h("612c" + "\uff1d".encode().hex() + "312b31")],
        CF,
    )
    case(s, "tsv", "a .tsv file is checked", "a.tsv", [t("a\t@SUM(A1)\n")], CF)
    case(
        s,
        "numbers_and_signs_ok",
        "signed numbers, lone signs and e-mail addresses pass",
        "a.csv",
        [t("rent,-1200\nrefund,+35.50\nnote,-\nmail,bob@example.com\n")],
        CF,
    )
    case(s, "txt_not_checked", "only .csv and .tsv are checked", "a.txt", [t("=1+1\n")], CF)
    case(s, "doubled_quote", 'a formula after ""', "a.csv", [t('a,""=1+1\n')], CF)
    case(s, "vertical_tab", "a formula after a vertical tab", "a.csv", [t("a,\x0b=1+1\n")], CF)
    case(s, "sep_line", "a cell after a sep= separator", "a.csv", [t("sep=~\na~=1+1\n")], CF)
    case(s, "sep_line_ok", "data with a sep= separator", "a.csv", [t("sep=~\nrent~-1200\n")], CF)
    case(s, "sep_line_formula", "sep= names a formula character", "a.csv", [t("sep==\na=b\n")], CF)
    case(s, "sep_line_long", "sep= names several characters", "a.csv", [t("sep=~~\na\n")], CF)
    case(
        s,
        "non_ascii_digits",
        "a sign before non-ASCII digits is not a number",
        "a.csv",
        [h("612c2d" + "\u0661\u0662".encode().hex())],
        CF,
    )
    case(s, "number_quote_then_space_ok", "a number, a quote, then a space", "a.csv",
         [t('a,"-1" \n')], CF)  # fmt: skip
    case(s, "number_space_then_quote", "a number, a space, then a quote", "a.csv",
         [t('a,-1 "\n')], CF)  # fmt: skip
    case(s, "number_nbsp", "a no-break space after a number is not white space", "a.csv",
         [h("612c2d31" + "\u00a0".encode().hex())], CF)  # fmt: skip
    case(s, "number_exponent_ok", "a signed exponent", "a.csv", [t("a,-1.5E+3\n")], CF)
    case(
        s,
        "off_by_default",
        "without the option nothing is reported",
        "a.csv",
        [t("=1+1\n")],
        pol(allowed=[".csv"], magic=False, filename=False),
    )

    # ---------------- content: text types must hold text ----------------
    s = "content_text"
    TX = pol(allowed=[".txt", ".csv", ".json", ".md", ".log"], magic=False, filename=False)
    elf = "7f454c46020101" + "00" * 9
    for cid, name, data in [
        ("elf_txt", "a.txt", [h(elf)]),
        ("pe_md", "a.md", [h("4d5a9000030000000400")]),
        ("elf_csv", "a.csv", [h(elf)]),
        ("macho_fat_json", "a.json", [h("cafebabe00000002")]),
        ("macho64_le", "a.txt", [h("cffaedfe07000001")]),
        ("wasm", "a.txt", [h("0061736d01000000")]),
        ("pdf_no_nul", "a.txt", [t("%PDF-1.7\n%%EOF\n")]),
        ("pdf_late_header", "a.txt", [h("feff"), t("x" * 1017 + "%PDF-")]),
        ("png", "a.log", png_of(1, 1)),
        ("nul_padded", "a.txt", [t("notes\n"), rep("00", 32)]),
        ("utf8_bom_nul", "a.txt", [h("efbbbf"), t("a\x00b")]),
        ("utf16_nul_char", "a.txt", [h("fffe" + "a\x00b".encode("utf-16-le").hex())]),
        ("utf16_odd_length", "a.txt", [h("fffe610062")]),
        ("utf16_lone_surrogate", "a.txt", [h("fffe00d86100")]),
        ("utf32_out_of_range", "a.txt", [h("fffe0000" + "00001100")]),
        ("mp4_mark_with_nul", "a.txt", [h("00000018"), t("ftypmp42")]),
    ]:
        case(s, cid, "not plain text: " + cid.replace("_", " "), name, data, TX)
    for cid, name, data in [
        ("utf8_ok", "a.txt", [t("café ☃\n")]),
        ("cp1252_csv_ok", "a.csv", [h("6e616d650a4a6f73e92c80"), t("\n")]),
        ("utf16_le_ok", "a.txt", [h("fffe" + "café\n".encode("utf-16-le").hex())]),
        ("utf16_be_ok", "a.csv", [h("feff" + "a,b\n".encode("utf-16-be").hex())]),
        ("utf32_le_ok", "a.txt", [h("fffe0000" + "hi\n".encode("utf-32-le").hex())]),
        ("utf32_be_ok", "a.txt", [h("0000feff" + "hi\n".encode("utf-32-be").hex())]),
        ("ansi_log_ok", "a.log", [t("\x1b[31mERR\x1b[0m\tdisk\r\n\x0c\x07\x08\n")]),
        ("starts_bm_ok", "a.csv", [t("BMW,BMI\n1,2\n")]),
        ("starts_riff_ok", "a.md", [t("RIFF chunks\n")]),
        ("xml_in_txt_ok", "a.txt", [t('<?xml version="1.0"?><a/>\n')]),
        ("json_ok", "a.json", [t('{"a": [1, "x"], "b": null}\n')]),
        ("pdf_header_late_ok", "a.md", [t("x" * 1020 + "%PDF-")]),
    ]:
        case(s, cid, "plain text: " + cid[:-3].replace("_", " "), name, data, TX)
    case(s, "bin_not_judged", "other types are not judged as text", "a.bin", [h(elf)],
         pol(allowed=[".bin"], magic=False, filename=False))  # fmt: skip
    case(s, "content_off", "no content checks, no text check", "a.txt", [h(elf)],
         pol(allowed=[".txt"], magic=False, filename=False, content=False))  # fmt: skip
    case(s, "gzip_once", "an archive named .txt is reported once", "a.txt",
         [h("1f8b0800" + "00" * 16)], TX)  # fmt: skip

    # ---------------- content: archives ----------------
    C = pol(magic=False, filename=False)
    s = "content_archive"
    case(s, "normal", "ordinary zip", "a.zip", [fl("zip_normal.zip")], C)
    case(s, "docx_normal", "ordinary docx", "a.docx", [fl("docx_normal.docx")], C)
    case(s, "empty_zip", "zip with no entries", "a.zip", [fl("zip_empty.zip")], C)
    # ZIP data under a name that is not an archive extension still gets the archive checks.
    slip = make_zip([("../../evil.php", b"<?php system($_GET[1]);")])
    case(
        s,
        "renamed_zip_txt",
        "zip named .txt (starts with a local header)",
        "notes.txt",
        [h(slip.hex())],
        C,
    )
    case(
        s,
        "renamed_zip_csv",
        "zip named .csv with a dangerous entry",
        "data.csv",
        [h(make_zip([("shell.php", b"x")]).hex())],
        C,
    )
    case(
        s,
        "zip_after_png",
        "zip appended to an image (found by its end record)",
        "a.png",
        PNG + [h(slip.hex())],
        C,
    )
    case(
        s,
        "zip_trailing_junk",
        "zip with bytes after its end record",
        "notes.txt",
        [h(slip.hex()), t("junk")],
        C,
    )
    case(
        s,
        "truncated_local_header",
        "starts like a zip but is cut short",
        "notes.txt",
        [h(slip[:40].hex())],
        C,
    )
    # Entry names follow the rules for uploaded names, folder by folder.
    case(
        s,
        "entry_reserved_name",
        "entry named CON.txt",
        "a.zip",
        [h(make_zip([("CON.txt", b"x")]).hex())],
        C,
    )
    case(
        s,
        "entry_reserved_folder",
        "entry under a folder named aux",
        "a.zip",
        [h(make_zip([("aux/readme.txt", b"x")]).hex())],
        C,
    )
    case(
        s,
        "entry_rtl_override",
        "entry name with U+202E",
        "a.zip",
        [h(make_zip([("a\u202efdp.txt", b"x")]).hex())],
        C,
    )
    case(
        s,
        "entry_ads_colon",
        "entry name with an NTFS stream colon",
        "a.zip",
        [h(make_zip([("notes.txt:hidden", b"x")]).hex())],
        C,
    )
    case(
        s,
        "entry_names_ok",
        "ordinary folders and names",
        "a.zip",
        [h(make_zip([("docs/console.txt", b"x"), ("COM10/r\u00e9sum\u00e9.txt", b"x")]).hex())],
        C,
    )

    # Nested archives: found by their bytes, opened to max_archive_depth, one shared budget.
    def nest(levels: int, leaf: tuple[str, bytes]) -> bytes:
        data = make_zip([leaf])
        for i in range(levels - 1):
            data = make_zip([(f"{i}.zip", data)])
        return data

    case(
        s,
        "nested_traversal",
        "../ inside a zip inside the zip",
        "a.zip",
        [h(nest(2, ("../../evil.php", b"x")).hex())],
        C,
    )
    case(
        s,
        "nested_by_bytes",
        "a zip named photo.jpg holding shell.php",
        "a.zip",
        [h(make_zip([("photo.jpg", make_zip([("shell.php", b"x")]))]).hex())],
        C,
    )
    for cid, name in [
        ("nested_in_directory_entry", "inner/"),
        ("nested_in_backslash_entry", "inner\\"),
    ]:
        case(
            s,
            cid,
            f"a zip held by an entry named {name!r} is opened",
            "a.zip",
            [h(make_zip([(name, make_zip([("shell.php", b"x")]))]).hex())],
            C,
        )
    for cid, byte in [("cp437_control_name", b"\x01"), ("cp437_del_name", b"\x7f")]:
        named = make_zip([("abcdef.txt", b"x")]).replace(b"abcdef", b"abc" + byte + b"ef")
        case(s, cid, f"CP437 byte {byte!r} in a name is a control character", "a.zip",
             [h(named.hex())], C)  # fmt: skip
    flagged = bytearray(make_zip([("abcdef.txt", b"x")]).replace(b"abcdef", b"abc\xffef"))
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        flagged[flagged.find(sig) + at + 1] |= 0x08  # flag bit 11: the name is UTF-8
    case(s, "utf8_flag_invalid_name", "a name flagged UTF-8 that is not", "a.zip",
         [h(bytes(flagged).hex())], C)  # fmt: skip
    case(
        s,
        "nested_gzip",
        "gzip data inside, under a .txt name",
        "a.zip",
        [h(make_zip([("notes.txt", bytes.fromhex("1f8b0800000000000003") + b"x")]).hex())],
        C,
    )
    case(
        s,
        "nested_three_levels_ok",
        "three levels of clean archives",
        "a.zip",
        [h(nest(3, ("readme.txt", b"hello")).hex())],
        C,
    )
    case(
        s,
        "nested_too_deep",
        "a zip at level four is not opened",
        "a.zip",
        [h(nest(4, ("readme.txt", b"hello")).hex())],
        C,
    )
    broken = make_zip([("a.txt", b"hello")])[:-10]
    case(
        s,
        "nested_broken",
        "a cut-off zip inside fails integrity",
        "a.zip",
        [h(make_zip([("inner.zip", broken)], compress=False).hex())],
        C,
    )
    offset_only = bytearray(b"JUNKJUNK" + make_zip([("shell.php", b"<?php ?>")]))
    p = offset_only.rfind(b"PK\x05\x06")
    _, _, n1, n2, size, off = struct.unpack_from("<4H2I", offset_only, p + 4)
    struct.pack_into("<4H2I", offset_only, p + 4, 1, 1, n1, n2, size + 4, off + 8)
    case(
        s,
        "nested_found_by_declared_offset",
        "a nested zip whose end record leads only by its declared offset is opened",
        "a.zip",
        [h(make_zip([("data.dat", bytes(offset_only))], compress=False).hex())],
        C,
    )
    # Files inside must be the type their name says, like uploads (ASVS 5.2.2).
    png = bytes.fromhex(PNG[0]["hex"])
    case(
        s,
        "entry_php_as_png",
        "PHP inside, named .png",
        "a.zip",
        [h(make_zip([("img/logo.png", b"<?php system($_GET[1]); ?>")]).hex())],
        C,
    )
    case(
        s,
        "entry_real_png",
        "a real PNG inside passes",
        "a.zip",
        [h(make_zip([("img/logo.png", png)]).hex())],
        C,
    )
    case(
        s,
        "entry_xml_without_declaration",
        "XML parts need no declaration",
        "a.zip",
        [h(make_zip([("data.xml", b"<root/>")]).hex())],
        C,
    )
    case(
        s,
        "entry_empty_pdf",
        "an empty .pdf entry has no signature",
        "a.zip",
        [h(make_zip([("empty.pdf", b"")]).hex())],
        C,
    )
    case(
        s,
        "nested_entry_mismatch",
        "checked in nested zips too",
        "a.zip",
        [h(make_zip([("in.zip", make_zip([("x.jpg", b"MZ")]))]).hex())],
        C,
    )
    elf = b"\x7fELF\x02\x01\x01" + bytes(9)
    for cid, desc, entries in [
        ("entry_text_elf", "an executable named .txt", [("notes.txt", elf)]),
        ("entry_text_nul", "a NUL byte at the end of a .log", [("a.log", b"ok\n" * 900 + b"\0")]),
        ("entry_text_utf16_bad", "a .csv with a UTF-16 mark that is not UTF-16",
         [("a.csv", b"\xff\xfea")]),
        ("nested_entry_text", "checked in nested zips too",
         [("in.zip", make_zip([("x.json", b"\xca\xfe\xba\xbe\0\0\0\x02")]))]),
        ("entry_text_ok", "UTF-8, cp1252 and UTF-16 text entries",
         [("a.txt", "café\n".encode()), ("b.csv", b"Jos\xe9,1\n"),
          ("c.md", b"\xff\xfe" + "hi\n".encode("utf-16-le"))]),
    ]:  # fmt: skip
        case(s, cid, desc, "a.zip", [h(make_zip(entries, compress=False).hex())], C)
    # The archive limits can be set per policy.
    rows = b"".join(b"row %d,%d,ok\n" % (i % 97, i % 13) for i in range(5000))  # about 17:1
    three = make_zip([("a.txt", b"x"), ("b.txt", b"x"), ("c.txt", b"x")])
    case(
        s,
        "limit_entries",
        "max_archive_entries: 2",
        "a.zip",
        [h(three.hex())],
        pol(magic=False, filename=False, content_opts={"max_archive_entries": 2}),
    )
    case(
        s,
        "limit_entries_stops_levels",
        "once the count is broken, a cut-off zip found earlier is not opened",
        "a.zip",
        [
            h(
                make_zip(
                    [
                        ("a.zip", make_zip([(f"{i}.txt", b"x") for i in range(5)])),
                        ("b.zip", broken),
                    ],
                    compress=False,
                ).hex()
            )
        ],
        pol(magic=False, filename=False, content_opts={"max_archive_entries": 3}),
    )
    case(
        s,
        "limit_depth",
        "max_archive_depth: 1 leaves a nested zip unopened",
        "a.zip",
        [h(make_zip([("in.zip", make_zip([("a.txt", b"x")]))]).hex())],
        pol(magic=False, filename=False, content_opts={"max_archive_depth": 1}),
    )
    case(
        s,
        "limit_ratio",
        "max_compression_ratio: 10",
        "a.zip",
        [h(make_zip([("a.txt", rows)]).hex())],
        pol(magic=False, filename=False, content_opts={"max_compression_ratio": 10}),
    )
    case(
        s,
        "limit_unpacked",
        "max_unpacked_size: 1KB",
        "a.zip",
        [h(make_zip([("a.txt", b"x" * 2000)]).hex())],
        pol(magic=False, filename=False, content_opts={"max_unpacked_size": "1KB"}),
    )
    case(
        s,
        "limit_ratio_default",
        "the same file under the default ratio passes",
        "a.zip",
        [h(make_zip([("a.txt", rows)]).hex())],
        C,
    )
    # Archive formats nothing here parses fail under any name, recognised by their bytes.
    case(s, "renamed_gzip", "gzip data named .txt", "notes.txt", [h("1f8b0800000000000003")], C)
    case(
        s, "renamed_7z", "7-Zip data named .csv", "data.csv", [h("377abcaf271c0004" + "00" * 24)], C
    )
    case(
        s,
        "renamed_rar5",
        "RAR 5 data named .txt",
        "notes.txt",
        [h("526172211a070100" + "00" * 24)],
        C,
    )
    case(
        s,
        "renamed_tar",
        "tar (ustar at 257) named .txt",
        "notes.txt",
        [rep("00", 257), t("ustar"), rep("00", 250)],
        C,
    )
    v7 = bytearray(512)
    v7[0:15] = b"../../shell.php"
    v7[100:108] = b"0000644\0"
    v7[124:136] = b"%011o\0" % 4
    v7[148:156] = b" " * 8
    v7[156] = ord("0")
    v7[148:156] = b"%06o\0 " % sum(v7)
    empty_v7 = bytearray(v7)
    empty_v7[0:100] = b"\0" * 100
    empty_v7[148:156] = b"        "
    empty_v7[148:156] = b"%06o\0 " % sum(empty_v7[:512])
    empty_v7 = bytes(empty_v7) + b"x" * 512
    # "hello " * 400 compressed by liblzma, then given a 70,000-byte dictionary size.
    odd_lzma = bytes.fromhex(
        "5d70110100ffffffffffffffff00341949ee8de95fc1f0f71744508562c30882dc60e3f764c3ffffe04a0000"
    )
    newc = b"070701" + b"".join(b"%08X" % v for v in (1, 0o100644, 0, 0, 1, 0, 4, 0, 0, 0, 0, 2, 0))
    # A tar behind 300 zero bytes, coded as LZMA literals by a minimal encoder: its range coder
    # starts with four zero bytes, and its dictionary size is not one xz recognises.
    zero_start_lzma = bytes.fromhex(
        "5d010001002c2900000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000080fe79348fb5318fd91ba514794700e60b705846f495d3fd922f6520912a"
        "357434e7e72d6b00e6a5b02953e65e00fd49ffb140c72d332d3b04e972a11c091ce5dbf08f80000000292876"
        "c0b2967b79b5cfaafb899b72f939095e5f6716faae63592c250bdd2b00000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000"
    )

    def with_field(header: bytes, at: int, value: bytes) -> bytes:
        """``header`` with bytes ``at`` set to ``value`` and its checksum recomputed."""
        block = bytearray(header[:512])
        block[at : at + len(value)] = value
        block[148:156] = b" " * 8
        block[148:156] = b"%06o\0 " % sum(block)
        return bytes(block)

    lenient_tars = (
        (
            "renamed_tar_mode_nul",
            "a tar whose mode field is all NUL",
            with_field(v7, 100, b"\0" * 8),
        ),
        (
            "renamed_tar_mode_base256",
            "a tar whose mode is base-256",
            with_field(v7, 100, b"\x80\0\0\0\0\0\x01\xed"),
        ),
        (
            "renamed_tar_size_junk",
            "a tar whose size has junk after a NUL",
            with_field(v7, 124, b"16\0zzzzzzzz\0"),
        ),
        (
            "renamed_tar_after_text",
            "a 512-byte text block, then a tar",
            (b"meeting notes\n" * 40)[:512] + bytes(v7),
        ),
    )
    for cid, desc, data in (
        ("renamed_v7_tar", "an old V7-format tar named .txt", bytes(v7) + b"x" * 512),
        ("renamed_ar", "an ar archive named .txt", b"!<arch>\n" + b"debian-binary   "),
        ("renamed_v7_tar_empty_name", "an old V7 tar whose first header has an empty name", empty_v7),
        ("renamed_compress_flags_0c", "Unix compress with block mode off", b"\x1f\x9d\x0c" + b"\0" * 16),
        ("renamed_cpio_newc", "a new-format cpio archive named .txt", newc + b"x\0"),
        ("renamed_lz4", "an LZ4 frame named .txt", bytes.fromhex("04224d186440a7") + b"\0" * 4),
        ("renamed_lzh", "an LHA archive named .txt", b"\x20\x00-lh5-" + b"\0" * 24),
        ("renamed_lzma_odd_dictionary", "raw LZMA with a 70,000-byte dictionary named .txt", bytes(odd_lzma)),
        ("renamed_lzma_huge_dictionary", "raw LZMA with a dictionary too large to try",
         odd_lzma[:1] + struct.pack("<I", 0xFFFFFFFE) + odd_lzma[5:]),
        ("cpio_magic_in_text_ok", "text that starts with 070701", b"070701 is just a number\n"),
        ("renamed_lzma_zero_start_code", "raw LZMA whose range coder starts with zeros",
         zero_start_lzma),
        ("lzma_shaped_kotlin_builtins_ok", "a Kotlin builtins file whose header looks like LZMA",
         bytes.fromhex("000000030000000100000000000000070a660a066b6f746c696e0a09436c6f6e6561626c65")
         + b"kotlin.Any\nkotlin.String\n" * 20),
        *((cid, desc, data + b"x" * 512) for cid, desc, data in lenient_tars),
        ("text_ok", "an ordinary text file of several blocks", b"meeting notes, line\n" * 600),
        ("cpio_name_without_nul", "an old binary cpio header whose name has no NUL is not cpio",
         struct.pack("<HHHHHHHHHHH", 0o070707, 0, 0, 0o100644, 0, 0, 0, 0, 0, 0, 8) + b"\0" * 4
         + b"A" * 8 + b"x" * 100),
    ):  # fmt: skip
        case(s, cid, desc, "notes.dat", [h(data.hex())], C)
    case(
        s,
        "renamed_lzma",
        "raw LZMA (xz's .lzma format) named .txt",
        "notes.txt",
        [h("5d00008000" + "ff" * 8 + "00" + "00" * 8)],
        C,
    )
    # An uncompressed TIFF laid out as ImageMagick writes it (header, pixels, then the IFD):
    # its header also reads as an LZMA header with a 128 MiB dictionary, but is not LZMA.
    tif_px = bytes([1, 2, 0, 0, 0, 0, 5, 6, 7, 8]) + bytes((i * 7) % 251 + 1 for i in range(246))
    tif_tags = [(256, 3, 16), (257, 3, 16), (258, 3, 8), (259, 3, 1), (262, 3, 1), (273, 4, 8),
                (277, 3, 1), (278, 3, 16), (279, 4, len(tif_px))]  # fmt: skip
    strip_first_tif = (
        b"II*\x00"
        + struct.pack("<I", 8 + len(tif_px))
        + tif_px
        + struct.pack("<H", len(tif_tags))
        + b"".join(struct.pack("<HHII", tag, kind, 1, v) for tag, kind, v in tif_tags)
        + b"\0" * 4
    )
    case(
        s,
        "strip_first_tiff_ok",
        "an uncompressed TIFF whose header looks like LZMA with a huge dictionary",
        "a.tif",
        [h(strip_first_tif.hex())],
        C,
    )
    arj_basic = bytes([30, 11, 1, 0, 0, 0, 2, 0]) + bytes(22) + b"a.arj\0\0"
    arj = (
        b"\x60\xea"
        + struct.pack("<H", len(arj_basic))
        + arj_basic
        + struct.pack("<I", zlib.crc32(arj_basic))
    )
    case(
        s, "renamed_arj", "ARJ with a valid header CRC, named .txt", "notes.txt", [h(arj.hex())], C
    )
    case(
        s,
        "arj_bad_crc",
        "ARJ marker without a matching header CRC is not ARJ",
        "notes.dat",
        [h((arj[:-1] + b"\x00").hex())],
        C,
    )
    case(
        s,
        "bzip2_needs_block_magic",
        "text starting BZh9 is not bzip2",
        "notes.txt",
        [t("BZh91 is a part number")],
        C,
    )
    case(
        s,
        "renamed_bzip2",
        "bzip2 named .txt",
        "notes.txt",
        [h("425a6839314159265359" + "00" * 8)],
        C,
    )
    eocd_disk1 = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 0, 0, 0, 0, 0)
    case(
        s,
        "end_record_other_disk",
        "end-record bytes with disk number 1 are not a zip here",
        "notes.dat",
        [t("text "), h(eocd_disk1.hex())],
        C,
    )
    case(
        s,
        "nul_in_entry_name",
        "an entry name containing NUL is ambiguous across parsers, so it fails closed",
        "a.zip",
        [fl("zip_nul_in_entry_name.zip")],
        C,
    )
    case(s, "bomb", "high compression ratio", "bomb.zip", [fl("zip_bomb.zip")], C)
    case(
        s,
        "bomb_huge",
        "ratio and declared size over the limits",
        "bomb.zip",
        [fl("zip_bomb_huge.zip")],
        C,
    )
    case(s, "slip_dotdot", "../ entry", "a.zip", [fl("zip_slip_dotdot.zip")], C)
    case(
        s,
        "dangerous_dot_only_entry",
        "an entry named uploads/.php",
        "a.zip",
        [h(make_zip([("uploads/.php", b"<?php ?>")]).hex())],
        C,
    )
    case(s, "slip_nested", "a/../../ entry", "a.zip", [fl("zip_slip_nested.zip")], C)
    for i, part in enumerate(("...", ". .", ".. ", ". ")):
        case(
            s,
            f"slip_dot_space_part_{i}",
            f"entry with a part {part!r}",
            "a.zip",
            [h(make_zip([(f"a/{part}/{part}/evil.txt", b"x")]).hex())],
            C,
        )
    case(
        s,
        "slip_dot_space_part_nested",
        "entry with a part '. .' inside a zip inside the zip",
        "a.zip",
        [h(make_zip([("in.zip", make_zip([(". ./evil.txt", b"x")]))]).hex())],
        C,
    )
    case(s, "slip_absolute", "absolute entry", "a.zip", [fl("zip_slip_absolute.zip")], C)
    case(s, "slip_drive", "drive-letter entry", "a.zip", [fl("zip_slip_drive.zip")], C)
    case(
        s, "slip_backslash", "backslash traversal entry", "a.zip", [fl("zip_slip_backslash.zip")], C
    )
    case(
        s,
        "dotdot_in_name_ok",
        "'..' inside a name is not traversal",
        "a.zip",
        [fl("zip_dotdot_in_name_ok.zip")],
        C,
    )
    case(
        s,
        "hidden_in_comment",
        "benign archive hidden in the end record's comment",
        "a.zip",
        [fl("zip_inner_in_comment.zip")],
        C,
    )
    case(
        s,
        "unlisted_entry",
        "a local entry the central directory does not list",
        "a.zip",
        [fl("zip_unlisted_entry.zip")],
        C,
    )
    case(
        s,
        "gap_before_directory",
        "bytes between the last entry and the central directory",
        "a.zip",
        [fl("zip_gap_before_directory.zip")],
        C,
    )
    case(
        s,
        "renamed_local",
        "local header name differs from the central directory",
        "a.zip",
        [fl("zip_renamed_local.zip")],
        C,
    )
    case(
        s,
        "streamed_ok",
        "entries written with data descriptors are fine",
        "a.zip",
        [fl("zip_streamed_ok.zip")],
        C,
    )
    case(
        s,
        "descriptor_ok",
        "a hand-built deflate entry with a data descriptor is fine",
        "a.zip",
        [fl("zip_descriptor_ok.zip")],
        C,
    )
    case(
        s,
        "descriptor_hidden_header",
        "a hidden local header inside the declared compressed range",
        "a.zip",
        [fl("zip_descriptor_hidden_header.zip")],
        C,
    )
    case(
        s,
        "descriptor_stored",
        "a stored entry with a data descriptor",
        "a.zip",
        [fl("zip_descriptor_stored.zip")],
        C,
    )
    case(
        s,
        "descriptor_bad_size",
        "a descriptor whose size differs from the directory",
        "a.zip",
        [fl("zip_descriptor_bad_size.zip")],
        C,
    )
    case(s, "prefixed", "data before the archive", "a.zip", [fl("zip_prefixed.zip")], C)
    case(s, "trailing_junk", "data after the end record", "a.zip", [fl("zip_trailing_junk.zip")], C)
    case(
        s,
        "comment_ok",
        "an archive comment that reaches the end is fine",
        "a.zip",
        [fl("zip_comment_ok.zip")],
        C,
    )
    case(s, "symlink", "symbolic link entry", "a.zip", [fl("zip_symlink.zip")], C)
    two = make_zip([("a.txt", b"hello"), ("b.txt", b"world")])
    case(s, "zip64_ok", "a ZIP64 end record that agrees", "a.zip", [h(to_zip64(two).hex())], C)
    case(
        s,
        "zip64_count_mismatch",
        "ZIP64 record counts one entry of two",
        "a.zip",
        [h(to_zip64(two, count=1).hex())],
        C,
    )
    case(
        s,
        "zip64_second_disk",
        "ZIP64 record names disk 1",
        "a.zip",
        [h(to_zip64(two, disk=1).hex())],
        C,
    )
    asi_body = struct.pack("<IHIHH", 0, 0o120777, 0, 0, 0)
    asi_link = struct.pack("<HH", 0x756E, len(asi_body)) + asi_body
    pk_body = struct.pack("<IIHH", 0, 0, 0, 0) + b"../../etc/passwd"
    pk_link = struct.pack("<HH", 0x000D, len(pk_body)) + pk_body
    case(
        s,
        "symlink_asi_extra",
        "link mode in an ASi Unix extra field",
        "a.zip",
        [h(make_zip_extra(asi_link).hex())],
        C,
    )
    case(
        s,
        "symlink_pkware_extra",
        "link target in a PKWARE Unix extra field",
        "a.zip",
        [h(make_zip_extra(pk_link).hex())],
        C,
    )
    case(
        s,
        "symlink_reparse_point",
        "Windows reparse-point attribute",
        "a.zip",
        [h(make_zip_extra(b"", attr=0x420, create_system=0).hex())],
        C,
    )
    for name, stored, shown, what in (
        ("unicode_path_stored_dangerous", "evil.php", "invoice.txt", "a dangerous stored name"),
        ("unicode_path_stored_traversal", "../../x", "invoice.txt", "a traversal stored name"),
        ("unicode_path_shown_dangerous", "invoice.txt", "evil.php", "a dangerous Unicode Path"),
        ("unicode_path_same_name_ok", "caf\u00e9.txt", "caf\u00e9.txt", "matching names"),
    ):
        case(
            s,
            name,
            f"Unicode Path extra field: {what}",
            "a.zip",
            [h(make_zip_unicode_path(stored, shown).hex())],
            C,
        )
    for name, local, central, what in (
        ("unicode_path_local_only", "evil.php", None, "only in the local header"),
        ("unicode_path_central_only", None, "evil.php", "only in the central directory"),
        ("unicode_path_headers_differ", "a.txt", "b.txt", "different in the two headers"),
        ("unicode_path_headers_agree_ok", "caf\u00e9.txt", "caf\u00e9.txt", "the same in both"),
    ):
        case(
            s,
            name,
            f"Unicode Path extra field {what}",
            "a.zip",
            [h(make_zip_header_unicode_paths(local, central).hex())],
            C,
        )
    raw_utf8 = make_zip([("photoXXXgnp.txt", b"hi")]).replace(
        b"photoXXXgnp", b"photo\xe2\x80\xaegnp"
    )
    case(
        s,
        "raw_utf8_name_without_flag",
        "a name whose raw bytes are UTF-8 for U+202E, without the UTF-8 flag",
        "a.zip",
        [h(raw_utf8.hex())],
        C,
    )
    raw_utf8_stray = make_zip([("phXtoXXXgnp.txt", b"hi")]).replace(
        b"phXtoXXXgnp", b"ph\xfftoXXXgnp".replace(b"XXX", b"\xe2\x80\xae")
    )
    case(
        s,
        "raw_utf8_name_with_a_stray_byte",
        "a raw UTF-8 U+202E in a name that also has a byte that is not UTF-8",
        "a.zip",
        [h(raw_utf8_stray.hex())],
        C,
    )
    appended = make_zip([("shell.jsp", b"<% x %>" * 50)])
    p = appended.rfind(b"PK\x05\x06")
    disk1 = appended[: p + 4] + struct.pack("<HH", 1, 1) + appended[p + 8 :]
    case(
        s,
        "appended_zip_disk_one",
        "a ZIP after 680 bytes of text, its end record naming disk 1",
        "notes.txt",
        [h((b"plain text notes\n" * 40 + disk1).hex())],
        C,
    )
    stray = (
        bytes(range(256)) * 12 + b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 2, 2, 999, 123, 0)
    )
    case(
        s,
        "stray_end_record_not_zip",
        "end-record bytes that lead to no central directory",
        "notes.dat",
        [h(stray.hex())],
        C,
    )
    unreal = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 1, 2, 2, 999, 123, 0)
    for n, cid, what in (
        (64, "stray_end_records_64_not_zip", "64 end-record signatures are each judged"),
        (65, "stray_end_records_65_zip", "65 end-record signatures make it a ZIP"),
    ):
        case(s, cid, what, "notes.dat", [h((bytes(range(256)) * 12 + unreal * n).hex())], C)
    patched = bytearray(make_zip([("a.txt", b"hello")]))
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        pos = patched.index(sig)
        patched[pos + at] |= 0x20
    case(
        s,
        "patched_entry",
        "an entry flagged as patched data (bit 5)",
        "a.zip",
        [h(bytes(patched).hex())],
        C,
    )
    ut = struct.pack("<HHBI", 0x5455, 5, 1, 0)
    case(
        s,
        "extra_timestamp_ok",
        "an ordinary timestamp extra field",
        "a.zip",
        [h(make_zip_extra(ut).hex())],
        C,
    )
    case(
        s,
        "symlink_dos_host",
        "symlink mode bits with a non-Unix 'created by' byte",
        "a.zip",
        [fl("zip_symlink_dos_host.zip")],
        C,
    )
    case(
        s,
        "modes_ok",
        "regular file, executable file and directory modes are not links",
        "a.zip",
        [fl("zip_modes_ok.zip")],
        C,
    )
    case(s, "dangerous_exe", "dangerous entry extension", "a.zip", [fl("zip_dangerous_exe.zip")], C)
    case(
        s,
        "dangerous_embedded_xlsm",
        "a macro-enabled workbook inside an Office package is a dangerous entry",
        "a.docx",
        [fl("docx_embedded_xlsm.docx")],
        C,
    )
    case(
        s,
        "dangerous_upper",
        "dangerous extension, uppercase",
        "a.zip",
        [fl("zip_dangerous_upper.zip")],
        C,
    )
    case(
        s,
        "dangerous_nested",
        "dangerous entry in a subdirectory",
        "a.zip",
        [fl("zip_dangerous_nested.zip")],
        C,
    )
    case(
        s,
        "not_a_zip",
        ".zip that is not a zip fails closed",
        "a.zip",
        [t("this is not a zip file")],
        C,
    )
    case(s, "corrupt_docx", "truncated docx fails closed", "a.docx", [fl("docx_corrupt.docx")], C)
    case(
        s,
        "size_lie",
        "an entry inflating beyond its declared size",
        "a.zip",
        [fl("zip_size_lie.zip")],
        C,
    )
    case(s, "bzip2_entry", "an entry the inflater cannot check", "a.zip", [fl("zip_bzip2.zip")], C)
    case(
        s,
        "double_ext_entry",
        "an entry with a double extension",
        "a.zip",
        [fl("zip_double_ext.zip")],
        C,
    )
    for name, desc in [
        ("entry_dot_part", "an entry judged by its last part other than '.'"),
        ("entry_dot_parts_mixed", "an entry's type from its last real part, mixed separators"),
        ("entry_no_file_name", "an entry with data and no file name"),
        ("entry_dot_dirs_ok", "empty directory entries, '.' parts dropped"),
    ]:
        case(s, name, desc, "a.zip", [fl(f"zip_{name}.zip")], C)
    case(
        s,
        "multi_dot_entry_ok",
        "harmless dotted entry names",
        "a.zip",
        [fl("zip_multi_dot_ok.zip")],
        C,
    )
    UN = pol(allowed=[".7z", ".gz", ".tar"], magic=False, filename=False)
    case(
        s,
        "uninspected_7z",
        ".7z is not parsed, so it fails",
        "a.7z",
        [h("377abcaf271c"), rep("00", 26)],
        UN,
    )
    case(
        s,
        "uninspected_gz",
        ".gz is not parsed, so it fails",
        "a.gz",
        [h("1f8b08"), rep("00", 8)],
        UN,
    )
    JAR = pol(allowed=[".jar"], magic=False, filename=False)  # .jar is on the dangerous list
    case(s, "jar_ext", ".jar is treated as an archive", "a.jar", [fl("zip_normal.zip")], JAR)
    case(
        s,
        "upper_ext",
        "archive extension match is case-insensitive",
        "A.ZIP",
        [fl("zip_slip_dotdot.zip")],
        C,
    )
    case(
        s,
        "truncated_input",
        "partially loaded file is not vouched for",
        "big.zip",
        [t("PK\u0003\u0004")],
        C,
        declared_size=50_000_000,
    )
    case(
        s,
        "trailing_space_scanned",
        "trailing space does not skip the archive scan",
        "a.zip ",
        [fl("zip_slip_dotdot.zip")],
        C,
    )
    case(
        s,
        "disabled",
        "content checks can be switched off",
        "a.zip",
        [fl("zip_slip_dotdot.zip")],
        pol(magic=False, filename=False, content=False),
    )

    # ---------------- content: images / polyglots ----------------
    s = "content_image"
    case(s, "clean_png", "clean image", "a.png", PNG, C)
    case(
        s,
        "php_in_png",
        "PHP appended to a PNG",
        "a.png",
        PNG + [t("<?php system($_GET['c']); ?>")],
        C,
    )
    case(s, "script_in_png", "script tag", "a.png", PNG + [t("<script>alert(1)</script>")], C)
    case(
        s,
        "script_upper",
        "pattern match is ASCII case-insensitive",
        "a.png",
        PNG + [t("<SCRIPT>")],
        C,
    )
    case(s, "js_uri", "javascript: URI", "a.jpg", JPG + [t("javascript:alert(1)")], C)
    for cid, code in (("echo", "<?=`$_GET[0]`;?>padding"), ("space", "<? system($_GET[0]); ?>"),
                      ("newline", "<?\nsystem($_GET[0]);\n?>")):  # fmt: skip
        case(s, f"short_tag_{cid}", "a short PHP tag with code after it", "a.jpg",
             JPG + [t(code)], C)  # fmt: skip
    case(s, "short_tag_run_too_short_ok", "15 printable bytes after the tag is not a match",
         "a.jpg", JPG + [t("<?=" + "a" * 15), h("00")], C)  # fmt: skip
    case(s, "short_tag_xml_declaration_ok", "an XML declaration is not a short tag", "a.jpg",
         JPG + [t('<?xml version="1.0" encoding="UTF-8"?>')], C)  # fmt: skip
    case(
        s,
        "asp",
        "<% is not a pattern: two bytes occur by chance in compressed data",
        "a.png",
        PNG + [t("<% eval %>")],
        C,
    )
    case(
        s,
        "ssi_exec",
        "a server-side include command",
        "a.png",
        PNG + [t('<!--#exec cmd="id" -->')],
        C,
    )
    case(s, "html_in_gif", "html tag", "a.gif", GIF + [t("<html><body>")], C)
    case(
        s,
        "several_patterns",
        "each matching pattern yields a finding, in list order",
        "a.png",
        PNG + [t("<script>"), t("<?php"), t("<html>")],
        C,
    )
    case(s, "bmp_clean", "bmp is an image extension", "a.bmp", BMP, C)
    case(s, "tiff_php", "tiff is an image extension", "a.tiff", TIF + [t("<?php")], C)
    case(
        s,
        "gifar",
        "GIF that is also a ZIP/JAR",
        "a.gif",
        GIF + [t("PK\u0003\u0004"), rep("00", 10)],
        C,
    )
    case(
        s,
        "gifar_outside_window",
        "PK marker beyond the first 512 bytes is not flagged",
        "a.gif",
        GIF + [rep("00", 600), t("PK\u0003\u0004")],
        C,
    )
    # image_dimensions: a small limit keeps the files tiny
    PX = pol(magic=False, filename=False, max_pixels=100)
    case(s, "pixels_at_limit", "10 x 10 at a 100-pixel limit passes", "a.png", png_of(10, 10), PX)
    case(s, "pixels_over_limit", "11 x 10 at a 100-pixel limit fails", "a.png", png_of(11, 10), PX)
    case(
        s,
        "gif_frame_past_screen",
        "a frame past the screen counts",
        "a.gif",
        gif_frame(5, 5, 60, 0, 1, 1),
        PX,
    )
    case(s, "jpeg_over_limit", "JPEG frame header over the limit", "a.jpg", jpg_of(20, 6), PX)
    case(
        s,
        "bmp_top_down_over",
        "negative (top-down) height counts by size",
        "a.bmp",
        bmp_of(10, -11),
        PX,
    )

    def png_chunk(kind: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        )

    png_ihdr = [png_chunk(b"IHDR", struct.pack(">IIBBBBB", w, w, 8, 0, 0, 0, 0)) for w in (1, 20)]
    jpeg_sof = [
        b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", w, w) + b"\x01\x01\x11\x00" for w in (1, 20)
    ]
    for cid, desc, ext, data in [
        ("png_second_ihdr", "a second IHDR before the image data is unreadable", "a.png",
         b"\x89PNG\r\n\x1a\n" + png_ihdr[0] + png_ihdr[1] + png_chunk(b"IDAT", b"")),
        ("jpeg_stuffed_marker", "FF 00 before the frame header is unreadable", "a.jpg",
         b"\xff\xd8\xff\x00\x00\x06\xff\xe0\x00\x0f" + jpeg_sof[0] + jpeg_sof[1]),
    ]:  # fmt: skip
        case(s, cid, desc, ext, [h(data.hex())], PX)
    jpeg_scan = bytes.fromhex(JPG_SOS)
    for marker in [0xC8, 0xDE, *range(0xF0, 0xFE)]:
        hidden = b"\xff" + bytes((marker,)) + b"\x00\x0f" + jpeg_sof[1]
        case(s, f"jpeg_marker_{marker:02x}", f"JPEG marker {marker:02X} before the frame header is "
             "unreadable", "a.jpg", [h((b"\xff\xd8" + hidden + jpeg_sof[0] + jpeg_scan).hex())], PX)  # fmt: skip
    for cid, desc, data in [
        ("jpeg_second_frame_header", "a second JPEG frame header is unreadable",
         b"\xff\xd8" + jpeg_sof[0] + jpeg_sof[1] + jpeg_scan),
        ("jpeg_no_start_of_scan", "a JPEG header with no start of scan is unreadable",
         b"\xff\xd8" + jpeg_sof[0]),
    ]:  # fmt: skip
        case(s, cid, desc, "a.jpg", [h(data.hex())], PX)
    case(
        s,
        "tiff_largest_page",
        "the largest TIFF page counts",
        "a.tif",
        tif_pages((5, 5), (20, 20)),
        PX,
    )
    # Sizes a decoder may use that are not the first one read: a frame header after the first
    # scan, a bitstream larger than the WebP canvas, a SubIFD larger than its parent.
    sof_after = jpg_of(4, 4)[0]["hex"][: -len(JPG_SOS)] + JPG_SOS[: -len("ffd9")]
    sof_after += "ffc0000b08" + struct.pack(">HH", 20, 20).hex() + "01011100ffd9"
    vp8l = b"\x2f" + struct.pack("<I", (20 - 1) | ((20 - 1) << 14)) + b"\0" * 5
    canvas = b"VP8X" + struct.pack("<I", 10) + bytes(4) + (3).to_bytes(3, "little") * 2
    webp_big = b"WEBP" + canvas + b"VP8L" + struct.pack("<I", len(vp8l)) + vp8l
    subifd = bytearray(b"II*\x00" + struct.pack("<I", 8))
    subifd += struct.pack("<H", 3) + struct.pack("<HHII", 256, 4, 1, 4)
    subifd += struct.pack("<HHII", 257, 4, 1, 4) + struct.pack("<HHII", 330, 4, 1, 50)
    subifd += struct.pack("<I", 0)
    subifd += struct.pack("<H", 2) + struct.pack("<HHII", 256, 4, 1, 20)
    subifd += struct.pack("<HHII", 257, 4, 1, 20) + struct.pack("<I", 0)
    for cid, desc, name, data in (
        ("jpeg_frame_after_scan", "a JPEG frame header after the first scan is unreadable",
         "a.jpg", bytes.fromhex(sof_after)),
        ("webp_bitstream_over_canvas", "a WebP bitstream larger than its canvas is unreadable",
         "a.webp", b"RIFF" + struct.pack("<I", len(webp_big)) + webp_big),
        ("tiff_subifd_counts", "a TIFF SubIFD is a page too", "a.tif", bytes(subifd)),
    ):  # fmt: skip
        case(s, cid, desc, name, [h(data.hex())], PX)

    def tif_ifd(*entries: tuple[int, int, int]) -> list[dict[str, Any]]:
        body = b"".join(struct.pack("<HHII", tag, kind, 1, v) for tag, kind, v in entries)
        return [h((b"II*\x00" + struct.pack("<IH", 8, len(entries)) + body + b"\0" * 4).hex())]

    for cid, desc, data in [
        ("tiff_repeated_width", "a repeated ImageWidth is unreadable",
         tif_ifd((256, 3, 5), (257, 3, 5), (256, 3, 20))),
        ("tiff_tile_over", "a tile over the limit counts",
         tif_ifd((256, 3, 1), (257, 3, 1), (322, 4, 11), (323, 4, 10))),
        ("tiff_ifd_overlap", "an IFD that points into itself is unreadable",
         [h((b"II*\x00" + struct.pack("<IH", 8, 2) + struct.pack("<HHII", 256, 3, 1, 5)
             + struct.pack("<HHII", 257, 3, 1, 5) + struct.pack("<I", 14)).hex())]),
    ]:  # fmt: skip
        case(s, cid, desc, "a.tif", data, PX)
    case(
        s,
        "webp_vp8x_over",
        "extended WebP canvas over the limit",
        "a.webp",
        webp_of(
            b"VP8X", b"\x10\0\0\0" + (11 - 1).to_bytes(3, "little") + (10 - 1).to_bytes(3, "little")
        ),
        PX,
    )
    case(
        s,
        "webp_vp8_at_limit",
        "lossy WebP at the limit passes",
        "a.webp",
        webp_of(b"VP8 ", b"\0\0\0\x9d\x01\x2a" + struct.pack("<HH", 10, 10) + b"\0" * 8),
        PX,
    )
    # unreadable headers fail closed
    case(
        s,
        "png_first_chunk_not_ihdr",
        "PNG whose first chunk is not IHDR",
        "a.png",
        [h("89504e470d0a1a0a0000000d49444154"), rep("00", 17)],
        PX,
    )
    case(s, "jpeg_height_from_dnl", "JPEG height 0 (set later by DNL)", "a.jpg", jpg_of(10, 0), PX)
    case(
        s,
        "gif_no_trailer",
        "GIF that ends before its trailer",
        "a.gif",
        [h(gif_frame(5, 5, 0, 0, 5, 5)[0]["hex"][:-2])],
        PX,
    )
    case(
        s,
        "tiff_ifd_loop",
        "TIFF whose IFD points back to itself",
        "a.tif",
        [h("49492a000800000002000001040001000000050000000101040001000000050000000800000000")],
        PX,
    )
    case(
        s,
        "polyglot_non_gif",
        "PK in a non-GIF is not a GIFAR",
        "a.bin",
        [t("XYZ"), t("PK\u0003\u0004")],
        C,
    )

    # ---------------- content: svg / html ----------------
    # .svg and the HTML extensions are on the built-in dangerous list, so allow them explicitly:
    # these cases test the content checks, not the extension check.
    SVGC = pol(allowed=[".svg", ".html", ".htm", ".xhtml"], magic=False, filename=False)
    s = "content_svg"
    SV = '<svg xmlns="http://www.w3.org/2000/svg">{}</svg>'
    case(s, "clean", "plain svg", "a.svg", [t(SV.format('<circle r="5"/>'))], SVGC)
    case(s, "script", "script element", "a.svg", [t(SV.format("<script>alert(1)</script>"))], SVGC)
    case(
        s,
        "handler_spaced",
        "event handler with space before =",
        "a.svg",
        [t(SV.format('<rect onclick ="x"/>'))],
        SVGC,
    )
    case(
        s,
        "handler_other_name",
        "any on* attribute, not just the classic four",
        "a.svg",
        [t(SV.format('<animate onbegin="x"/>'))],
        SVGC,
    )
    case(
        s,
        "handler_after_slash",
        "handler right after a slash",
        "a.svg",
        [t('<svg/onload="x"></svg>')],
        SVGC,
    )
    case(
        s,
        "handler_data_attr_ok",
        "data-onclick is not an event handler",
        "a.svg",
        [t(SV.format('<rect data-onclick="x"/>'))],
        SVGC,
    )
    case(
        s,
        "handler_text_ok",
        "on = in text with no name is not a handler",
        "a.svg",
        [t(SV.format("<text>turn it on = done</text>"))],
        SVGC,
    )
    case(
        s,
        "script_prefixed",
        "script under a namespace prefix",
        "a.svg",
        [t(SV.format("<x:script>alert(1)</x:script>"))],
        SVGC,
    )
    case(
        s,
        "foreign_object",
        "foreignObject embeds HTML",
        "a.svg",
        [t(SV.format("<foreignObject><p>x</p></foreignObject>"))],
        SVGC,
    )
    case(s, "iframe", "iframe element", "a.svg", [t(SV.format('<iframe src="x"/>'))], SVGC)
    case(
        s,
        "js_decimal_ref",
        "javascript: spelled with a decimal reference",
        "a.svg",
        [t(SV.format('<set to="&#106;avascript:x"/>'))],
        SVGC,
    )
    case(
        s,
        "js_hex_ref",
        "javascript: spelled with a hex reference",
        "a.svg",
        [t(SV.format('<set to="&#x6A;avascript:x"/>'))],
        SVGC,
    )
    case(
        s,
        "js_tab",
        "javascript: with a tab inside",
        "a.svg",
        [t(SV.format('<set to="java\tscript:x"/>'))],
        SVGC,
    )
    case(s, "vbscript", "vbscript: URI", "a.svg", [t(SV.format('<set to="vbscript:x"/>'))], SVGC)
    case(
        s,
        "refs_in_text_ok",
        "ordinary character references in text",
        "a.svg",
        [t(SV.format("<text>&#169; &amp; &#xA0;</text>"))],
        SVGC,
    )
    case(
        s,
        "entity_decl",
        "entity declarations fail closed",
        "a.svg",
        [t('<!DOCTYPE svg [<!ENTITY a "b">]>' + SV.format("<text>&a;</text>"))],
        SVGC,
    )
    case(
        s,
        "public_doctype_ok",
        "a public DOCTYPE is fine",
        "a.svg",
        [t('<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "x.dtd">' + SV.format("<rect/>"))],
        SVGC,
    )
    case(
        s,
        "xml_stylesheet",
        "xml-stylesheet can run XSLT",
        "a.svg",
        [t('<?xml-stylesheet type="text/xsl" href="#x"?>' + SV.format("<rect/>"))],
        SVGC,
    )
    case(
        s,
        "encoding_utf7",
        "UTF-7 cannot be scanned",
        "a.svg",
        [t('<?xml version="1.0" encoding="UTF-7"?>' + SV.format("<rect/>"))],
        SVGC,
    )
    case(
        s,
        "encoding_latin1_ok",
        "ISO-8859-1 is readable",
        "a.svg",
        [t("<?xml version='1.0' encoding='ISO-8859-1'?>" + SV.format("<rect/>"))],
        SVGC,
    )
    for cid, desc, text in [
        (
            "encoding_in_comment_first",
            "the first declaration counts, even in a comment",
            '<!-- <?xml encoding="utf-7"?> --><?xml version="1.0" encoding="utf-8"?>',
        ),
        (
            "encoding_not_at_start",
            "a declaration after other markup counts",
            '<svg xmlns="http://www.w3.org/2000/svg"/><?xml encoding="utf-7"?>',
        ),
        (
            "encoding_word_end",
            "a longer word ending in encoding counts",
            '<?xml version="1.0" xencoding="utf-7"?>',
        ),
        (
            "encoding_mixed_quotes_ok",
            "either quote closes the value",
            '<?xml version="1.0" encoding="utf-8\'?>',
        ),
    ]:
        case(s, cid, desc, "a.svg", [t(text + SV.format("<rect/>"))], SVGC)
    case(
        s,
        "script_upper",
        "script, uppercase",
        "a.svg",
        [t(SV.format("<SCRIPT>alert(1)</SCRIPT>"))],
        SVGC,
    )
    case(s, "onload", "onload handler", "a.svg", [t('<svg onload="alert(1)"/>')], SVGC)
    for cid, desc, text in [
        ("attlist_default", "an ATTLIST default attribute fails closed",
         '<!DOCTYPE svg [<!ATTLIST svg onload CDATA "alert(1)">]><svg/>'),
        ("doctype_subset", "an internal DTD subset fails closed, even with only a comment",
         '<!DOCTYPE svg [ <!-- x --> ]><svg/>'),
        ("xhtml_doctype_named_ref", "an XHTML public identifier and an HTML named reference",
         '<!DOCTYPE svg PUBLIC "-//W3C//DTD XHTML 1.1//EN" "x.dtd">'
         '<svg><set to="javascript&colon;alert(1)"/></svg>'),
        ("html_named_ref", "a named reference XML does not define fails closed",
         '<svg><set to="javascript&colon;alert(1)"/></svg>'),
        ("href_after_decoy_quote", "an external href after a decoy quote in text",
         SV.format('<text>href="#</text><a href="http://evil.example/"><text>x</text></a>')),
        ("animated_href", "an animation that sets an external href",
         SV.format('<a href="#"><animate attributeName="href" to="http://evil.example/"/></a>')),
        ("xml_named_refs", "the five XML named references pass",
         SV.format("<text>&amp;&lt;&gt;&quot;&apos;</text>")),
        ("non_ascii_prefix", "a script element under a non-ASCII prefix",
         SV.format("<\u00e9:script>alert(1)</\u00e9:script>")),
    ]:  # fmt: skip
        case(s, cid, desc, "a.svg", [t(text)], SVGC)
    case(s, "onerror", "onerror handler", "a.svg", [t('<svg><image onerror="x"/></svg>')], SVGC)
    case(s, "onclick", "onclick handler", "a.svg", [t('<svg><a onclick="x"/></svg>')], SVGC)
    case(
        s,
        "onmouseover",
        "onmouseover handler",
        "a.svg",
        [t('<svg><a onmouseover="x"/></svg>')],
        SVGC,
    )
    for cid, desc, body in (
        ("animate_href_char_ref", "an animation of an href spelled with a character reference",
         '<svg><a href="#x"><set attributeName="&#x68;ref" to="https://example.invalid/"/></a></svg>'),
        ("animate_href_beside_other_animation", "an href animated between fragments, beside "
         "another animation's by= value: every animation value is judged",
         '<svg><use href="#a"><animate attributeName="href" values="#a;#b"/>'
         '<animateTransform attributeName="transform" by="90"/></use></svg>'),
        ("animate_href_fragment_char_ref_ok", "an href animated to a fragment written as a "
         "character reference",
         '<svg><use href="#a"><set attributeName="href" to="&#35;b"/></use></svg>'),
    ):  # fmt: skip
        case(s, cid, desc, "a.svg", [t(body)], SVGC)
    case(
        s,
        "js_uri",
        "javascript: link",
        "a.svg",
        [t('<svg><a href="javascript:alert(1)"/></svg>')],
        SVGC,
    )
    case(
        s,
        "data_html",
        "data:text/html URI",
        "a.svg",
        [t('<svg><a href="data:text/html;base64,AA"/></svg>')],
        SVGC,
    )
    case(
        s,
        "xlink_fragment_ok",
        "xlink:href to a fragment is harmless",
        "a.svg",
        [
            t(
                '<svg xmlns:xlink="http://www.w3.org/1999/xlink"><defs><circle id="c"/></defs><use xlink:href="#c"/></svg>'
            )
        ],
        SVGC,
    )
    case(
        s,
        "href_fragment_ok",
        "href to a fragment is harmless",
        "a.svg",
        [t('<svg><use href="#c"/></svg>')],
        SVGC,
    )
    case(
        s,
        "href_external",
        "href to an external resource",
        "a.svg",
        [t('<svg><image href="http://evil.example/x.png"/></svg>')],
        SVGC,
    )
    case(
        s,
        "xlink_external",
        "xlink:href to an external resource",
        "a.svg",
        [t('<svg><image xlink:href="https://evil.example/x.png"/></svg>')],
        SVGC,
    )
    case(
        s,
        "href_whitespace",
        "whitespace around '=' does not hide the href",
        "a.svg",
        [t('<svg><use href\t=\n"http://e.example/x.svg#a"/></svg>')],
        SVGC,
    )
    case(
        s,
        "href_single_quote",
        "single-quoted href",
        "a.svg",
        [t("<svg><image href='http://e.example/x.png'/></svg>")],
        SVGC,
    )
    case(
        s,
        "href_empty",
        "empty href is not a fragment",
        "a.svg",
        [t('<svg><use href=""/></svg>')],
        SVGC,
    )
    case(
        s,
        "href_space_then_fragment",
        "leading space before # is trimmed",
        "a.svg",
        [t('<svg><use href=" #c"/></svg>')],
        SVGC,
    )
    case(
        s,
        "utf16_le_bom",
        "UTF-16LE with BOM cannot be scanned",
        "a.svg",
        [h("fffe"), h("3c0073007600670020006f006e006c006f00610064003d0022002200"), h("3e00")],
        SVGC,
    )
    case(
        s,
        "utf16_be_bom",
        "UTF-16BE with BOM cannot be scanned",
        "a.svg",
        [h("feff"), h("003c0073007600670029")],
        SVGC,
    )
    case(
        s,
        "nul_byte",
        "embedded NUL bytes suggest UTF-16 without BOM",
        "a.svg",
        [t("<svg>"), h("00"), t("</svg>")],
        SVGC,
    )
    case(
        s,
        "utf8_bom_ok",
        "UTF-8 BOM is fine",
        "a.svg",
        [h("efbbbf"), t(SV.format("<circle/>"))],
        SVGC,
    )
    case(
        s,
        "multi_threat",
        "several threats, one finding each in list order",
        "a.svg",
        [t('<svg onload="x"><script></script><a href="javascript:x"/></svg>')],
        SVGC,
    )
    case(
        s,
        "trailing_dot_scanned",
        "trailing dot does not skip the SVG scan",
        "a.svg.",
        [t(SV.format("<script>x</script>"))],
        SVGC,
    )
    case(
        s,
        "trailing_space_scanned",
        "trailing space does not skip the SVG scan",
        "a.svg ",
        [t(SV.format("<script>x</script>"))],
        SVGC,
    )
    s = "content_html"
    case(
        s,
        "html",
        "html upload is always flagged",
        "a.html",
        [t("<html><body>hi</body></html>")],
        SVGC,
    )
    case(s, "htm", ".htm", "a.htm", [t("hi")], SVGC)
    case(s, "xhtml", ".xhtml", "a.xhtml", [t("hi")], SVGC)
    case(s, "upper", "extension match is case-insensitive", "A.HTML", [t("hi")], SVGC)

    # ---------------- pipeline / integration ----------------
    s = "pipeline"
    FULL = pol(
        allowed=[".pdf", ".png", ".jpg"],
        size="1MB",
        ct=["application/pdf", "image/png", "image/jpeg"],
    )
    case(s, "good_pdf", "everything passes", "resume.pdf", PDF, FULL, ct="application/pdf")
    case(
        s,
        "oversized_not_inspected",
        "an SVG over file_size.max is judged as cut off: no content findings",
        "a.svg",
        [t("<svg onload='alert(1)'>" + " " * 40 + "</svg>")],
        pol(allowed=[".svg"], size=32, magic=False),
    )
    case(s, "good_png", "everything passes (png)", "pic.png", PNG, FULL, ct="image/png")
    case(
        s,
        "php_as_png",
        "PHP renamed to .png: magic bytes and image content both fail",
        "pic.png",
        [t("<?php system($_GET['c']); ?>")],
        FULL,
        ct="image/png",
    )
    case(
        s,
        "polyglot_png_php",
        "valid PNG header with PHP inside",
        "pic.png",
        PNG + [t("<?php echo 1; ?>")],
        FULL,
        ct="image/png",
    )
    case(
        s,
        "double_ext_shell",
        "classic double extension",
        "shell.php.png",
        PNG,
        FULL,
        ct="image/png",
    )
    case(
        s,
        "traversal_everything",
        "traversal name with a disallowed extension",
        "../../etc/passwd",
        [t("x")],
        FULL,
        ct="text/plain",
    )
    case(s, "empty_pdf", "empty file named .pdf", "a.pdf", [], FULL, ct="application/pdf")
    case(
        s,
        "all_defaults",
        "no policy rules at all: filename, magic bytes and content are on",
        "a.png",
        PNG,
        {"version": "1"},
    )
    case(
        s,
        "finding_order",
        "findings follow validator order: extension, content-type, size, filename, magic, content",
        "bad name.php",
        [t("<?php ?>")],
        FULL,
        ct="text/html",
    )


# ---- generation -------------------------------------------------------------------
def materialise(parts: list[dict[str, Any]]) -> bytes:
    out = b""
    for p in parts:
        if "text" in p:
            out += p["text"].encode("utf-8")
        elif "hex" in p:
            out += bytes.fromhex(p["hex"])
        elif "repeat" in p:
            out += bytes.fromhex(p["repeat"]["hex"]) * p["repeat"]["count"]
        elif "file" in p:
            out += (OUT / p["file"]).read_bytes()
        else:
            raise ValueError(p)
    return out


def expected(c: Case) -> dict[str, Any]:
    inp = c["input"]
    data = materialise(inp["data"])
    upload = UploadInput(
        inp["filename"], data, inp["content_type"], inp.get("declared_size", len(data))
    )
    result = UploadSentinel.from_policy(Policy._from_dict(c["policy"])).validate_upload(upload)
    return {
        "passed": result.passed,
        "findings": [
            {"check": f.check, "passed": f.passed, "severity": f.severity.value}
            for f in result.findings
        ],
    }


def main() -> None:
    write_files()
    build_cases()
    show = "--table" in sys.argv
    total = 0
    for suite, cases in SUITES.items():
        for c in cases:
            c["expect"] = expected(c)
            total += 1
            if show:
                bad = [
                    f"{f['check']}:{f['severity']}"
                    for f in c["expect"]["findings"]
                    if not f["passed"]
                ]
                print(
                    f"{c['id']:46s} {'PASS' if c['expect']['passed'] else 'FAIL'}  {', '.join(bad)}"
                )
        doc = {"suite": suite, "cases": cases}
        (OUT / f"{suite}.json").write_text(
            json.dumps(doc, indent=1, ensure_ascii=False) + "\n", "utf-8"
        )
    ids = [c["id"] for cs in SUITES.values() for c in cs]
    assert len(ids) == len(set(ids)), "duplicate case ids"
    print(f"wrote {total} cases in {len(SUITES)} suites", file=sys.stderr)


if __name__ == "__main__":
    main()
