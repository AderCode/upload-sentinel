"""Faster versions of the SVG character-reference decoder and the PDF name reader give the
same answers as the straightforward versions they replaced."""

from __future__ import annotations

import random

import pytest

from upload_sentinel.validators.active_content import _HEX_ESCAPE, _NAME, _names
from upload_sentinel.validators.content import _CHAR_REF_RE, _decode_char_refs

PIECES = [b"&#", b"x", b"4", b"1", b"6", b"a", b";", b"&", b"#", b"\t", b"\n", b"9", b"0", b"f",
          b"200", b"/", b"#4A", b"#zz", b" ", b"(", b"J", b"S", b"\r"]  # fmt: skip


def straightforward_decode(lowered: bytes) -> bytes:
    def one(m):
        ref = m.group(1)
        code = int(ref[1:], 16) if ref.startswith(b"x") else int(ref)
        return bytes([code]).lower() if code < 128 else m.group(0)

    return _CHAR_REF_RE.sub(one, lowered).translate(None, b"\t\n\r")


def straightforward_names(chunk: bytes) -> set[bytes]:
    return {_HEX_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), m[1]) for m in _NAME.finditer(chunk)}


@pytest.mark.parametrize("seed", range(4))
def test_both_agree_on_random_inputs(seed):
    rng = random.Random(seed)  # noqa: S311
    for _ in range(20_000):
        data = b"".join(rng.choices(PIECES, k=rng.randint(0, 30)))
        assert _decode_char_refs(data) == straightforward_decode(data), data
        assert _names(data) == straightforward_names(data), data


def test_a_very_long_character_reference_does_not_crash():
    from upload_sentinel import UploadSentinel

    s = UploadSentinel(allowed_extensions=[".svg"])
    for ref in (b"&#" + b"9" * 5000 + b";", b"&#x" + b"f" * 5000 + b";"):
        result = s.validate_bytes(b"<svg><a href='" + ref + b"'/></svg>", "a.svg")
        assert not result.passed  # a non-fragment href, as before


def test_leading_zeros_of_any_length_still_decode():
    assert _decode_char_refs(b"&#" + b"0" * 6000 + b"106;") == b"j"
    assert _decode_char_refs(b"&#x" + b"0" * 6000 + b"6a;") == b"j"


@pytest.mark.parametrize("escapes", [10, 5000])
def test_names_agree_with_few_or_many_escapes(escapes):
    rng = random.Random(escapes)  # noqa: S311
    parts = [b"/J#61va", b"/#4%X" % rng.randrange(16), b"/Plain", b"/N%d" % rng.randrange(99)]
    chunk = b"".join(rng.choice(parts[:2]) for _ in range(escapes))
    chunk += b"".join(rng.choice(parts[2:]) for _ in range(5000))
    assert _names(chunk) == straightforward_names(chunk)
