"""Name characters are checked by one compiled pattern, in time proportional to the name.

The pattern must agree exactly with the rule it replaced (a character in
``dangerous_filename_chars``, NUL, or a code point in ``dangerous_filename_control_ranges``),
checked here character by character on every boundary and on many random names.
"""

from __future__ import annotations

import io
import random
import time
import zipfile

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators.filename import (
    CONTROL_RANGES,
    DANGEROUS_CHARS,
    FilenameValidator,
    unsafe_path_component,
)


def _oracle(c: str) -> bool:
    return c in DANGEROUS_CHARS or any(lo <= ord(c) <= hi for lo, hi in CONTROL_RANGES)


def _interesting() -> list[str]:
    points = {0, 0x7E, 0x7F, 0xFFFF, 0x10FFFF, ord("a"), ord("-"), ord("]"), ord("^")}
    for lo, hi in CONTROL_RANGES:
        points.update((lo - 1, lo, hi, hi + 1))
    points.update(ord(c) for c in DANGEROUS_CHARS)
    return [chr(p) for p in sorted(points) if 0 <= p <= 0x10FFFF and not 0xD800 <= p <= 0xDFFF]


@pytest.mark.parametrize("c", _interesting())
def test_each_boundary_character_agrees_with_the_rule(c):
    assert unsafe_path_component(f"a{c}b") == _oracle(c)
    found = FilenameValidator()._check_dangerous_chars(f"x{c}y.txt")
    assert (not found.passed) == _oracle(c)


@pytest.mark.parametrize("seed", range(3))
def test_random_names_agree_with_the_rule(seed):
    rng = random.Random(seed)  # noqa: S311
    alphabet = _interesting() + list("abcXYZ019 ._")
    for _ in range(3000):
        name = "".join(rng.choices(alphabet, k=rng.randint(1, 12)))
        if name.split(".", 1)[0].rstrip(" ").upper() in {"CON", "NUL", "AUX", "PRN"}:
            continue
        assert unsafe_path_component(name) == any(_oracle(c) for c in name), ascii(name)


def test_long_entry_names_are_checked_quickly():
    # 120 entries with 60,000-character names: 7 MB of names. The per-character Python loop
    # this replaces took about 5 s for this; it now takes about 0.2 s.
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(120):
            z.writestr("n" * 60_000 + f"{i}.txt", b"")
    s = UploadSentinel(allowed_extensions=[".zip"], max_file_size=32 << 20)
    start = time.process_time()
    s.validate_bytes(b.getvalue(), "a.zip")
    assert time.process_time() - start < 3
