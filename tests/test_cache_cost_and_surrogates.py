"""The result cache counts what its entries really hold, so its byte bound holds for
non-ASCII text too; and sanitize_filename never turns a lone surrogate into "?"."""

from __future__ import annotations

import gc
import random
import tracemalloc

import pytest

from upload_sentinel import UploadSentinel, core
from upload_sentinel.sanitizers import content_disposition, sanitize_filename
from upload_sentinel.validators.filename import unsafe_path_component


def _astral_name(i: int) -> str:
    return "".join(chr(0x20000 + (i * 1300 + k) % 0xA000) for k in range(1250)) + ".txt"


def test_the_cache_holds_no_more_than_its_bound_with_non_ascii_names(monkeypatch):
    monkeypatch.setattr(core, "CACHE_MAX_BYTES_TOTAL", 2 << 20)
    s = UploadSentinel(cache_size=100_000)
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        for i in range(300):
            s.validate_bytes(b"x%d" % i, _astral_name(i))
        gc.collect()
        held = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    assert s._cache.stored_bytes <= 2 << 20
    assert held <= 1.2 * (2 << 20), held  # was about 3 times the bound


@pytest.mark.parametrize("name", ["report\ud800.pdf", "\udfff", "a𐀀b.txt", "\ud83d.pdf"])
def test_a_lone_surrogate_never_becomes_a_question_mark(name):
    out = sanitize_filename(name)
    assert "?" not in out and not unsafe_path_component(out)
    assert "?" not in content_disposition(name)


def test_random_names_with_surrogates_stay_safe():
    rng = random.Random(3)  # noqa: S311
    alphabet = list("ab.?_ -") + ["\ud800", "\udfff", "‮", "\U0001f600"]
    for _ in range(20_000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 12)))
        for limit in (255, rng.randrange(1, 10)):
            out = sanitize_filename(name, max_length=limit)
            assert "?" not in out and not any("\ud800" <= c <= "\udfff" for c in out), ascii(name)
