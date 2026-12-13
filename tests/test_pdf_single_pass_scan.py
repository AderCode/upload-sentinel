"""The PDF pre-scan reads the file once, as QPDF's tokenizer does, in time linear in its size:
comments, strings and stream data are told apart the way QPDF tells them apart, so values
QPDF would parse cannot be hidden from the count, and no shape of input makes it slow."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from tests.pdfbuild import build_pdf
from upload_sentinel import UploadSentinel
from upload_sentinel.validators import pdf_active

ON = UploadSentinel(allowed_extensions=[".pdf"], block_active_content=True, max_file_size=50 << 20)
H = b"%PDF-1.4\n"


def _active(data: bytes):
    return next(f for f in ON.validate_bytes(data, "a.pdf").findings if f.check == "active_content")


def _cpu(data: bytes) -> float:
    start = time.process_time()
    pdf_active.pdf_active_content(data, 100 << 20)
    return time.process_time() - start


SHAPES = {
    "stream keywords": lambda n: H + b"stream\n" * (n // 7),
    "stream after a dictionary, no endstream": lambda n: H + b"<<>>stream\n" * (n // 11),
    "escaped parentheses": lambda n: H + b"(" + b"\\(" * (n // 2),
    "unterminated nested strings": lambda n: H + b"(" * n,
    "parenthesis pairs in a string": lambda n: H + b"(" + b"()" * (n // 2) + b")",
    "unterminated hex string": lambda n: H + b"<" + b"a" * n,
    "openers": lambda n: H + b"<a" * (n // 2),
    "empty names": lambda n: H + b"/" * n,
    "escaped names": lambda n: H + b"/#41" * (n // 4),
    "comment lines": lambda n: H + b"%stream\n" * (n // 8),
}


@pytest.mark.parametrize("shape", SHAPES)
def test_the_scan_is_linear(shape):
    small, large = SHAPES[shape](200_000), SHAPES[shape](400_000)
    assert _cpu(large) < 3 * max(_cpu(small), 0.1)  # Windows counts CPU in 15.6 ms steps


def test_values_inside_comments_that_look_like_stream_data_are_counted(monkeypatch):
    monkeypatch.setattr(pdf_active, "MAX_TOKENS", 1000)
    finding = _active(build_pdf(b"[ %stream\n" + b"0 " * 2000 + b"\n%endstream\n]"))
    assert not finding.passed and "values" in finding.message


def _classic(objs: dict[int, bytes], offsets: dict[int, int] | None = None) -> bytes:
    """A PDF with a classic cross-reference table; ``offsets`` overrides where it says an
    object is, relative to the start of another object's text."""
    out, at = H, {}
    for num, body in objs.items():
        at[num] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (num, body)
    for num, (other, delta) in (offsets or {}).items():
        at[num] = at[other] + delta
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (max(at) + 1)
    out += b"".join(b"%010d 00000 n \n" % at[n] for n in sorted(at))
    return out + b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (max(at) + 1, xref)


def test_an_object_placed_inside_stream_data_is_refused():
    hidden = b"4 0 obj\n[" + b"0 " * 50 + b"]\nendobj\n"
    stream = b"<</Length %d>>stream\n" % len(hidden) + hidden + b"\nendstream"
    objs = {1: b"<</Type/Catalog/Pages 2 0 R>>", 2: b"<</Type/Pages/Kids[]/Count 0>>", 3: stream}
    data = _classic(objs, {4: (3, len(b"3 0 obj\n<</Length %d>>stream\n" % len(hidden)))})
    finding = _active(data)
    assert not finding.passed and "cross-reference" in finding.message


def test_a_plain_pdf_with_a_stream_passes():
    stream = b"<</Length 5>>stream\nhello\nendstream"
    objs = {1: b"<</Type/Catalog/Pages 2 0 R>>", 2: b"<</Type/Pages/Kids[]/Count 0>>", 3: stream}
    assert _active(_classic(objs)).passed


@pytest.mark.parametrize(
    "spelling",
    [b"/Size%x\n2000000", b"/Size\x002000000", b"/Size 000000000000002000000", b"/Si#7Ae 2000000"],
)
def test_a_declared_size_is_read_however_it_is_spelled(spelling):
    data = build_pdf()
    head, _, tail = data.partition(b"/Size ")
    number, _, rest = tail.partition(b"/")
    data = head + spelling + b"/" + rest
    finding = _active(data)
    assert not finding.passed and "objects" in finding.message


def test_a_size_given_by_reference_is_refused():
    data = build_pdf()
    head, _, tail = data.partition(b"/Size ")
    _, _, rest = tail.partition(b"/")
    assert not _active(head + b"/Size 9 0 R/" + rest).passed


def test_memory_does_not_grow_with_the_number_of_names():
    data = H + b"".join(b"/n%d " % i for i in range(400_000))
    tracemalloc.start()
    pdf_active.pdf_active_content(data, 100 << 20)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 2 * len(data)


@pytest.mark.parametrize("item", [b"(a)", b"<00>", b"[0 1]", b"<<>>", b"{}", b"/N"])
def test_an_index_holding_anything_but_integers_is_refused(item):
    finding = _active(build_pdf(b"<</Index[" + item + b" 0 5]>>"))
    assert not finding.passed and "/Index" in finding.message


def test_an_index_of_integers_and_comments_is_read():
    assert _active(build_pdf(b"<</Index[0 %c\n5]>>")).passed


@pytest.mark.parametrize("opener", [b"[", b"<<", b"[<<"])
def test_a_bracket_still_open_at_the_end_is_refused(opener):
    finding = _active(build_pdf() + opener)
    assert not finding.passed and "unbalanced" in finding.message


def test_integers_with_many_leading_zeros_are_read_by_their_value():
    zeros = b"0" * 5000
    stream = b"<</Length " + zeros + b"5>>stream\nhello\nendstream"
    assert _active(build_pdf(stream, b"<</Index[0 " + zeros + b"5]>>")).passed


def test_memory_does_not_grow_with_the_length_of_an_index():
    data = H + b"/Index[" + b"0 1 " * 200_000 + b"]"
    tracemalloc.start()
    pdf_active.pdf_active_content(data, 100 << 20)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 2 * len(data)
