"""sanitize_filename keeps its documented guarantees on the final, cut-down name, whatever the
replacement, and takes time in proportion to the name."""

from __future__ import annotations

import random

import pytest

from tests.timing import assert_proportional
from upload_sentinel.sanitizers import sanitize_filename
from upload_sentinel.textutil import ascii_upper, utf8_len
from upload_sentinel.validators.filename import RESERVED_NAMES, unsafe_path_component


def _safe(out: str, limit: int) -> bool:
    return (
        bool(out)
        and not unsafe_path_component(out)
        and ".." not in out
        and out[0] not in ". -"
        and out[-1] not in ". "
        and ascii_upper(out.split(".", 1)[0].rstrip(" ")) not in RESERVED_NAMES
        and utf8_len(out) <= limit
    )


@pytest.mark.parametrize(
    "name,replacement", [("CON", "-"), ("nul.txt", "-"), ("aux.pdf", " "), ("<>con", "-")]
)
def test_a_replacement_never_leads_or_unmasks_a_device_name(name, replacement):
    assert _safe(sanitize_filename(name, replacement=replacement), 255)


@pytest.mark.parametrize("limit", [4, 5, 8, 255])
def test_cutting_to_length_never_leaves_a_device_name(limit):
    for name in ("COM1" + " " * 251 + "x", "CON" + " " * 300 + ".txt", "nul." + "a" * 300):
        assert _safe(sanitize_filename(name, max_length=limit), limit), (name, limit)


def test_random_names_keep_every_guarantee():
    rng = random.Random(11)  # noqa: S311
    alphabet = list("aCcOoNnLPTUXu1209 .-_/\\:<>") + ["‮", "é", "\U0001f600"]
    for _ in range(30_000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 16)))
        limit = rng.choice([255, rng.randrange(2, 12)])
        replacement = rng.choice(["_", "-", " ", ""])
        out = sanitize_filename(name, max_length=limit, replacement=replacement)
        assert _safe(out, limit), (ascii(name), limit, replacement, ascii(out))


def test_a_long_run_of_spaces_takes_little_time():
    def name(n: int) -> str:
        return "a" + " " * n + "b.txt"

    assert_proportional(sanitize_filename, name(40_000), name(80_000))  # 80,000 took 27 s
