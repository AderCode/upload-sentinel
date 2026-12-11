"""Word field codes are read in time proportional to the document, whatever its bytes."""

from __future__ import annotations

import io
import random
import re
import time
import zipfile

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators.active_content import _instr_texts

ORACLE = re.compile(rb"<w:instrText\b[^>]*>(.*?)</w:instrText>", re.DOTALL)
PIECES = [b"<w:instrText", b"</w:instrText>", b">", b"<", b" ", b"x", b"X", b"_", b"DDE", b"\n",
          b"<w:instrTextX>", b"</w:instrText", b"w:instrText>"]  # fmt: skip


@pytest.mark.parametrize("seed", range(4))
def test_scan_agrees_with_the_regex(seed):
    rng = random.Random(seed)  # noqa: S311
    for _ in range(5000):
        data = b"".join(rng.choices(PIECES, k=rng.randint(0, 25)))
        assert _instr_texts(data) == ORACLE.findall(data), data


def docx(document: bytes) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", document)
    return b.getvalue()


@pytest.mark.parametrize("unit", [b"<w:instrText x>", b"<w:instrText>", b"<w:instrText "])
def test_crafted_documents_are_checked_quickly(unit):
    data = docx(unit * 200_000)
    sentinel = UploadSentinel(allowed_extensions=[".docx"], block_active_content=True)
    start = time.perf_counter()
    sentinel.validate_bytes(data, "a.docx")
    assert time.perf_counter() - start < 2.0


def test_dde_split_across_runs_is_still_found():
    xml = (
        b'<w:r><w:instrText xml:space="preserve"> DD</w:instrText></w:r>'
        b"<w:r><w:instrText>E cmd</w:instrText></w:r>"
    )
    sentinel = UploadSentinel(allowed_extensions=[".docx"], block_active_content=True)
    assert not sentinel.validate_bytes(docx(xml), "a.docx").passed
