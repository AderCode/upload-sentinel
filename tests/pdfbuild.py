"""Small well-formed PDFs for the active-content tests: a catalog (object 1, with ``catalog``
added to it) and an empty page tree (2), then ``objs`` from object 3 on, optionally more objects
in one compressed object stream, and a cross-reference stream naming them all."""

from __future__ import annotations

import zlib


def build_pdf(
    *objs: bytes,
    catalog: bytes = b"",
    packed: tuple[bytes, ...] = (),
    trailer: bytes = b"",
    objstm_filter: bytes = b"/FlateDecode",
    encode=zlib.compress,
) -> bytes:
    out = b"%PDF-1.7\n"
    offsets: dict[int, int] = {}
    packed_at: dict[int, int] = {}
    num = 1
    pages = b"<</Type/Pages/Kids[]/Count 0>>"
    for o in (b"<</Type/Catalog/Pages 2 0 R" + catalog + b">>", pages, *objs):
        offsets[num] = len(out)
        out += b"%d 0 obj\n" % num + o + b"\nendobj\n"
        num += 1
    if packed:
        stm = num + len(packed)
        head = body = b""
        for i, o in enumerate(packed):
            head += b"%d %d " % (num + i, len(body))
            body += o + b"\n"
            packed_at[num + i] = i
        data = encode(head + body)
        offsets[stm] = len(out)
        out += (
            b"%d 0 obj\n<</Type/ObjStm/N %d/First %d/Filter%s/Length %d>>stream\n"
            % (stm, len(packed), len(head), objstm_filter, len(data))
            + data
            + b"\nendstream\nendobj\n"
        )
        num = stm + 1
    offsets[num] = len(out)
    rows = b""
    for n in range(num + 1):
        if n in packed_at:
            rows += b"\x02" + (num - 1).to_bytes(4, "big") + bytes([packed_at[n]])
        elif n in offsets:
            rows += b"\x01" + offsets[n].to_bytes(4, "big") + b"\x00"
        else:
            rows += b"\x00\x00\x00\x00\x00" + (b"\xff" if n == 0 else b"\x00")
    return (
        out
        + b"%d 0 obj\n<</Type/XRef/Size %d/W[1 4 1]/Root 1 0 R%s/Length %d>>stream\n"
        % (num, num + 1, trailer, len(rows))
        + rows
        + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % offsets[num]
    )
