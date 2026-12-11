"""Opt-in: PDFs that can run code or carry files fail when block_active_content is on."""

from __future__ import annotations

import zlib

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy

ON = UploadSentinel(allowed_extensions=[".pdf"], block_active_content=True)
OFF = UploadSentinel(allowed_extensions=[".pdf"])


def pdf(*objects: bytes) -> bytes:
    body = b"".join(b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n" for i, o in enumerate(objects))
    return b"%PDF-1.7\n" + body + b"trailer\n<</Root 1 0 R>>\n%%EOF\n"


CLEAN = pdf(b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[]/Count 0>>")


def objstm(inner: bytes, filt: bytes = b"/FlateDecode") -> bytes:
    data = zlib.compress(inner) if filt == b"/FlateDecode" else inner
    return (
        b"<</Type/ObjStm/N 1/First 4/Filter"
        + filt
        + b"/Length %d>>\nstream\n" % len(data)
        + data
        + b"\nendstream"
    )


def _active(result):
    return [f for f in result.findings if f.check == "active_content"]


def test_off_by_default():
    data = pdf(b"<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert(1))>>>>")
    assert OFF.validate_bytes(data, "a.pdf").passed
    assert not _active(OFF.validate_bytes(data, "a.pdf"))


def test_clean_pdf_passes_with_an_info_finding():
    result = ON.validate_bytes(CLEAN, "a.pdf")
    assert result.passed
    assert [f.passed for f in _active(result)] == [True]


@pytest.mark.parametrize(
    "obj",
    [
        b"<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert(1))>>>>",
        b"<</S/Launch/F(cmd.exe)>>",
        b"<</Type/EmbeddedFile/Length 3>>",
        b"<</Type/Annot/AA<</O 3 0 R>>>>",
        b"<</Type/RichMedia>>",
        b"<</AcroForm<</XFA 5 0 R>>>>",
        b"<</S/J#61vaScript/JS 4 0 R>>",  # #xx escapes spell the same name
        b"<</S/#4A#53>>",
    ],
)
def test_active_pdf_fails(obj):
    result = ON.validate_bytes(pdf(b"<</Type/Catalog>>", obj), "a.pdf")
    assert not result.passed
    f = _active(result)[0]
    assert not f.passed and f.severity.value == "high"


def test_javascript_hidden_in_a_compressed_object_stream_fails():
    data = pdf(b"<</Type/Catalog>>", objstm(b"3 0 <</S/JavaScript/JS(x)>>"))
    assert not ON.validate_bytes(data, "a.pdf").passed


def test_object_stream_with_a_filter_we_cannot_decode_fails_closed():
    data = pdf(b"<</Type/Catalog>>", objstm(b"3 0 <</S/JS>>", b"/LZWDecode"))
    assert not ON.validate_bytes(data, "a.pdf").passed


def test_encrypted_pdf_fails_closed():
    data = CLEAN.replace(b"<</Root 1 0 R>>", b"<</Root 1 0 R/Encrypt 9 0 R>>")
    assert not ON.validate_bytes(data, "a.pdf").passed


def test_names_that_only_start_alike_pass():
    data = pdf(b"<</Type/Catalog/JSON 1/Javascripting 2/Launcher 3>>")
    assert ON.validate_bytes(data, "a.pdf").passed


def test_a_pdf_under_another_name_is_checked_by_its_bytes():
    s = UploadSentinel(allowed_extensions=[".txt"], block_active_content=True)
    data = pdf(b"<</S/JavaScript/JS(x)>>")
    assert not s.validate_bytes(data, "a.txt").passed


def test_policy_option(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("version: '1'\nrules:\n  content:\n    block_active_content: true\n")
    policy = Policy.load(p)
    assert policy.block_active_content is True
    assert policy.to_dict()["rules"]["content"]["block_active_content"] is True
    s = UploadSentinel.from_policy(policy)
    assert not s.validate_bytes(pdf(b"<</S/JavaScript>>"), "a.pdf").passed


def test_needs_content_checks(tmp_path):
    with pytest.raises(ValueError, match="block_active_content needs"):
        UploadSentinel(check_content=False, block_active_content=True)


def test_an_object_stream_bomb_fails_closed_without_inflating_it_all():
    bomb = pdf(b"<</Type/Catalog>>", objstm(b" " * 50_000_000))
    assert len(bomb) < 100_000
    result = ON.validate_bytes(bomb, "a.pdf")
    assert not result.passed
    assert "too large" in _active(result)[0].message


def _real_pdf(tmp_path, javascript: bool) -> bytes:
    """A PDF written by real libraries, with every dictionary in compressed object streams."""
    canvas = pytest.importorskip("reportlab.pdfgen.canvas")
    pikepdf = pytest.importorskip("pikepdf")
    src = tmp_path / "src.pdf"
    c = canvas.Canvas(str(src))
    c.drawString(72, 720, "Quarterly report")
    c.save()
    out = tmp_path / "out.pdf"
    with pikepdf.open(src) as doc:
        if javascript:
            doc.Root.OpenAction = doc.make_indirect(
                pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS=pikepdf.String("app.alert(1)"))
            )
        doc.save(out, object_stream_mode=pikepdf.ObjectStreamMode.generate)
    return out.read_bytes()


def test_real_pdf_with_object_streams_passes(tmp_path):
    data = _real_pdf(tmp_path, javascript=False)
    assert b"/ObjStm" in data and b"/JavaScript" not in data
    assert ON.validate_bytes(data, "a.pdf").passed


def test_real_pdf_with_javascript_in_object_streams_fails(tmp_path):
    data = _real_pdf(tmp_path, javascript=True)
    assert b"/JavaScript" not in data  # hidden from a plain byte search
    assert not ON.validate_bytes(data, "a.pdf").passed
