"""Every href in an SVG is judged, including one that sits inside another quoted value, and
an animation that sets an href is judged by the values it sets."""

from __future__ import annotations

import time

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".svg"])
X = '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'


def _fails(body: str) -> bool:
    result = S.validate_bytes((X + body + "</svg>").encode(), "a.svg")
    return "svg_script" in {f.check for f in result.failed_checks}


@pytest.mark.parametrize(
    "body",
    [
        '<text>href="#</text><a href="http://evil.example/"><text>x</text></a>',
        '<a title=\'href="#\' href="http://evil.example/"><text>x</text></a>',
        '<desc>href="#</desc><image href="http://evil.example/t.png"/>',
        '<!-- href="# --><use href="data:image/svg+xml;base64,PHN2Zy8+#a"/>',
        '<a href="#"><animate attributeName="href" to="http://evil.example/"/></a>',
        '<a href="#"><set attributeName="xlink:href" values="#a;javascript:x"/></a>',
    ],
)
def test_hrefs_hidden_behind_a_decoy_or_set_by_an_animation_fail(body):
    assert _fails(body)


def test_fragment_hrefs_and_ordinary_animations_pass():
    body = '<a href="#top"><animate attributeName="opacity" from="0" to="1"/></a><use href="#s"/>'
    assert not _fails(body)


@pytest.mark.parametrize("unit", ['href="', "href='x", 'href="#"'])
def test_many_hrefs_take_time_in_proportion(unit):
    def cpu(n: int) -> float:
        data = (X + unit * n).encode()
        start = time.process_time()
        S.validate_bytes(data, "a.svg")
        return time.process_time() - start

    assert cpu(400_000) < 3 * max(cpu(200_000), 0.1)
