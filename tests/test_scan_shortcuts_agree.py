"""The faster SVG character-reference decoder gives the same answers as the straightforward
version it replaced."""

from __future__ import annotations

import random

import pytest

from upload_sentinel.validators.content import _CHAR_REF_RE, _decode_char_refs

PIECES = [b"&#", b"x", b"4", b"1", b"6", b"a", b";", b"&", b"#", b"\t", b"\n", b"9", b"0", b"f",
          b"200", b"/", b"#4A", b"#zz", b" ", b"(", b"J", b"S", b"\r"]  # fmt: skip


def straightforward_decode(lowered: bytes) -> bytes:
    def one(m):
        ref = m.group(1)
        code = int(ref[1:], 16) if ref.startswith(b"x") else int(ref)
        return bytes([code]).lower() if code < 128 else m.group(0)

    return _CHAR_REF_RE.sub(one, lowered).translate(None, b"\t\n\r")


@pytest.mark.parametrize("seed", range(4))
def test_both_agree_on_random_inputs(seed):
    rng = random.Random(seed)  # noqa: S311
    for _ in range(20_000):
        data = b"".join(rng.choices(PIECES, k=rng.randint(0, 30)))
        assert _decode_char_refs(data) == straightforward_decode(data), data


def test_a_very_long_character_reference_does_not_crash():
    from upload_sentinel import UploadSentinel

    s = UploadSentinel(allowed_extensions=[".svg"])
    for ref in (b"&#" + b"9" * 5000 + b";", b"&#x" + b"f" * 5000 + b";"):
        result = s.validate_bytes(b"<svg><a href='" + ref + b"'/></svg>", "a.svg")
        assert not result.passed  # a non-fragment href, as before


def test_leading_zeros_of_any_length_still_decode():
    assert _decode_char_refs(b"&#" + b"0" * 6000 + b"106;") == b"j"
    assert _decode_char_refs(b"&#x" + b"0" * 6000 + b"6a;") == b"j"
