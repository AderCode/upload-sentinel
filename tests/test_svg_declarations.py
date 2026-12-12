"""SVG markup the byte scan cannot interpret fails closed: an internal DTD subset (default
attributes, entities), a named reference XML does not define, and active elements under any
namespace prefix, non-ASCII included."""

from __future__ import annotations

import time

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".svg"])
NS = 'xmlns="http://www.w3.org/2000/svg"'


def _failed(data: bytes) -> set[str]:
    return {f.check for f in S.validate_bytes(data, "a.svg").failed_checks}


@pytest.mark.parametrize(
    "svg",
    [
        f'<!DOCTYPE svg [<!ATTLIST svg onload CDATA "alert(1)">]><svg {NS}/>',
        f'<!DOCTYPE svg [<!ATTLIST a href CDATA "https://evil.example/">]><svg {NS}><a/></svg>',
        f"<!DOCTYPE svg [ <!-- only a comment --> ]><svg {NS}/>",
        '<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD XHTML 1.1//EN" "x.dtd">'
        f'<svg {NS}><a><set attributeName="href" to="javascript&colon;alert(1)"/></a></svg>',
    ],
)
def test_declarations_and_html_references_fail_closed(svg):
    assert "svg_encoding" in _failed(svg.encode())


def test_script_under_a_non_ascii_prefix_fails():
    svg = f'<svg {NS} xmlns:é="http://www.w3.org/2000/svg"><é:script>x</é:script></svg>'
    assert "svg_script" in _failed(svg.encode())


def test_an_svg_doctype_without_a_subset_and_xml_references_pass():
    svg = (
        '<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
        '"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">'
        f"<svg {NS}><text>&amp; &lt; &gt; &quot; &apos; &#38;</text></svg>"
    )
    assert not _failed(svg.encode())


@pytest.mark.parametrize(
    "unit", [b"<!doctype ", b"<\xc3\xa9\xc3\xa9\xc3\xa9", b"<" + b"a" * 1000, b"&"]
)
def test_crafted_inputs_take_time_in_proportion(unit):
    def cpu(n: int) -> float:
        data = b"<svg>" + unit * n
        start = time.process_time()
        S.validate_bytes(data, "a.svg")
        return time.process_time() - start

    small, large = cpu(200_000 // len(unit) * 4), cpu(400_000 // len(unit) * 4)
    assert large < 3 * max(small, 0.1)  # 0.1 s: Windows counts CPU in 15.6 ms steps
