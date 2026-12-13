"""Uploads named as text must hold text (ASVS 5.2.2): no other file type, no NUL bytes."""

from __future__ import annotations

import codecs
import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

TEXT_EXTS = [".txt", ".md", ".csv", ".tsv", ".log", ".json", ".yaml", ".toml", ".ini", ".rst"]
S = UploadSentinel(allowed_extensions=TEXT_EXTS)

ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x02\x00\x3e\x00"
PE = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 44 + b"PE\x00\x00"
BINARIES = {
    "elf": ELF,
    "pe": PE,
    "macho64": b"\xcf\xfa\xed\xfe\x07\x00\x00\x01",
    "macho32_be": b"\xfe\xed\xfa\xce\x00\x00\x00\x12",
    "fat": b"\xca\xfe\xba\xbe\x00\x00\x00\x02",
    "class": b"\xca\xfe\xba\xbe\x00\x00\x00\x41",
    "wasm": b"\x00asm\x01\x00\x00\x00",
    "png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    "pdf": b"%PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n",  # no NUL: caught by its signature
    "pdf_after_bom": codecs.BOM_UTF8 + b"%PDF-1.7\n%%EOF\n",
    "pdf_after_text": b"x" * 1000 + b"%PDF-1.7\n%%EOF\n",
    "zip": b"PK\x03\x04\x14\x00\x00\x00",
    "nul_padded": b"hello world\n" + b"\x00" * 64,
    "one_nul": b"name,total\nalice,1\x00\n",
    "utf8_bom_then_elf": b"\xef\xbb\xbf" + ELF,
    "utf16_odd": codecs.BOM_UTF16_LE + "hi".encode("utf-16-le") + b"\x00",
    "utf16_nul_char": codecs.BOM_UTF16_LE + "a\x00b".encode("utf-16-le"),
    "utf16_lone_surrogate": codecs.BOM_UTF16_LE + b"\x00\xd8a\x00",
    "utf32_bad": codecs.BOM_UTF32_LE + b"\x00\x00\x11\x00",
}


def _text(result):
    return [f for f in result.findings if f.check == "text_content"]


@pytest.mark.parametrize("ext", TEXT_EXTS)
@pytest.mark.parametrize("kind", sorted(BINARIES))
def test_binary_named_as_text_fails(kind, ext):
    result = S.validate_bytes(BINARIES[kind], f"notes{ext}")
    assert not result.passed
    found = _text(result)
    assert len(found) == 1 and not found[0].passed and found[0].severity.value == "high"


TEXTS = {
    "ascii": b"plain notes\n",
    "utf8": "café ☃ \U0001f600\n".encode(),
    "utf8_bom": codecs.BOM_UTF8 + "naïve\n".encode(),
    "utf16_le": codecs.BOM_UTF16_LE + "café \U0001f600\r\n".encode("utf-16-le"),
    "utf16_be": codecs.BOM_UTF16_BE + "café\n".encode("utf-16-be"),
    "utf32_le": codecs.BOM_UTF32_LE + "café\n".encode("utf-32-le"),
    "utf32_be": codecs.BOM_UTF32_BE + "café\n".encode("utf-32-be"),
    "cp1252_csv": "name,city\nJosé,München €\n".encode("cp1252"),
    "one_byte": b"x",
    "bom_only": codecs.BOM_UTF16_LE,
    "ansi_log": b"\x1b[31mERROR\x1b[0m\tdisk full\r\n\x0cnext page\n" * 50,
    "json": b'{"a": [1, 2.5, "x"], "b": null}\n',
    "yaml": b"key: value\nlist:\n  - one\n",
    "markdown": b"# Title\n\n```python\nprint('hi')\n```\n",
    "starts_bm": b"BMW,BMI\n1,2\n",  # text that starts like a BMP
    "starts_riff": b"RIFF notes\n",
    "starts_id3": b"ID3 tags are metadata\n",
    "xml_in_txt": b'<?xml version="1.0"?><a/>\n',
}


@pytest.mark.parametrize("ext", TEXT_EXTS)
@pytest.mark.parametrize("kind", sorted(TEXTS))
def test_text_passes(kind, ext):
    result = S.validate_bytes(TEXTS[kind], f"notes{ext}")
    found = _text(result)
    assert len(found) == 1 and found[0].passed, (kind, found)
    assert result.passed, [f for f in result.findings if not f.passed]


def test_other_types_are_not_judged_as_text():
    s = UploadSentinel(allowed_extensions=[".png", ".bin"])
    assert not _text(s.validate_bytes(ELF, "a.bin"))


def test_content_off_turns_it_off():
    s = UploadSentinel(allowed_extensions=[".txt"], check_content=False)
    assert not _text(s.validate_bytes(ELF, "a.txt"))


def test_uninspected_archive_is_reported_once():
    # A gzip stream named .txt is already refused as an archive; no second finding.
    result = S.validate_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 16, "a.txt")
    assert [f.check for f in result.findings if not f.passed] == ["content_not_inspected"]


def _zip(*entries: tuple[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


Z = UploadSentinel(allowed_extensions=[".zip"])


def _mistyped(data: bytes) -> bool:
    found = [f for f in Z.validate_bytes(data, "a.zip").findings if not f.passed]
    return "archive_type_mismatch" in {f.check for f in found}


@pytest.mark.parametrize("kind", sorted(set(BINARIES) - {"zip"}))  # a broken ZIP: integrity
def test_binary_entry_named_as_text_fails(kind):
    assert _mistyped(_zip(("docs/readme.txt", BINARIES[kind])))
    assert _mistyped(_zip(("inner.zip", _zip(("data.csv", BINARIES[kind])))))


def test_nul_far_into_a_large_entry_fails():
    log = b"line of log text\n" * 50_000 + b"\x00"
    assert _mistyped(_zip(("big.log", log), method=zipfile.ZIP_STORED))


@pytest.mark.parametrize("kind", sorted(TEXTS))
def test_text_entry_passes(kind):
    assert not _mistyped(_zip(("notes.md", TEXTS[kind])))


def test_utf16_entry_split_across_reads_passes():
    # Four-byte characters after a two-byte mark: one straddles every 64 KiB read.
    text = codecs.BOM_UTF16_LE + ("\U0001f600" * 70_000).encode("utf-16-le")
    assert not _mistyped(_zip(("emoji.txt", text)))
