"""The SVG checks take time in proportion to the file, whatever its bytes.

The event-handler and XML-declaration searches are hand-written scans. These tests check that
they give the same answers as the regular expressions they replace, on many small inputs, and
that inputs which made those expressions backtrack for minutes take well under a second.
"""

from __future__ import annotations

import random
import re

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.textutil import ASCII_WHITESPACE
from upload_sentinel.validators.content import _find_xml_decl_encoding, _has_svg_event_handler

_WS = re.escape(ASCII_WHITESPACE).encode("ascii")
EVENT_ORACLE = re.compile(rb"[" + _WS + rb"/\"':]on[a-z][a-z0-9_.:-]*[" + _WS + rb"]*=")
DECL_ORACLE = re.compile(
    rb"<\?xml[^>]*?encoding[" + _WS + rb"]*=[" + _WS + rb"]*[\"']([^\"']*)[\"']"
)
PIECES = [b"on", b"o", b"n", b"a", b"z", b"1", b":", b"-", b".", b"_", b" ", b"\t", b"\n", b"=",
          b"\"", b"'", b"/", b"<", b">", b"?", b"<?xml", b"encoding", b"utf-8", b"x"]  # fmt: skip


def _random_inputs(n: int, seed: int) -> list[bytes]:
    rng = random.Random(seed)  # noqa: S311
    return [b"".join(rng.choices(PIECES, k=rng.randint(0, 30))) for _ in range(n)]


@pytest.mark.parametrize("seed", range(4))
def test_event_scan_agrees_with_the_regex(seed):
    for data in _random_inputs(5000, seed):
        assert _has_svg_event_handler(data) == bool(EVENT_ORACLE.search(data)), data


@pytest.mark.parametrize("seed", range(4))
def test_declaration_scan_agrees_with_the_regex(seed):
    for data in _random_inputs(5000, seed):
        m = DECL_ORACLE.search(data)
        assert _find_xml_decl_encoding(data) == (m.group(1) if m else None), data


@pytest.mark.parametrize(
    "unit,count",
    [(b":ona", 100_000), (b" onclick", 50_000), (b"<?xml ", 70_000), (b"<?xml encoding='", 25_000)],
)
def test_crafted_svgs_are_checked_quickly(unit, count):
    def check(n: int) -> None:
        UploadSentinel().validate_bytes(b"<svg>" + unit * n + b"</svg>", "a.svg")

    assert_proportional(check, count // 2, count)


def test_event_handlers_are_still_found():
    for svg in (b'<svg onload="x()">', b"<svg\tONLOAD = 'x'>", b'<svg xlink:onclick="x">'):
        result = UploadSentinel().validate_bytes(svg + b"</svg>", "a.svg")
        assert not result.passed
