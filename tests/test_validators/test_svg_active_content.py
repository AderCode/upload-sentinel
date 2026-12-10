"""SVG active content: the scan must not call a file clean when a browser would run code from it.

The hostile inputs are the ways SVG carries script that a short list of byte patterns misses:
spacing around ``=``, event attributes other than the four classic ones, a namespace prefix on
``script``, elements that embed HTML or other documents, character references and whitespace
inside ``javascript:``, entity declarations, style sheets that run XSLT, and encodings the scan
cannot read. The benign inputs are what real editors export; they must keep passing.
"""

from __future__ import annotations

import pytest

from upload_sentinel.models import UploadInput
from upload_sentinel.validators.content import ContentValidator

NS = 'xmlns="http://www.w3.org/2000/svg"'


def svg(body: str, attrs: str = "", prolog: str = "") -> bytes:
    return f"{prolog}<svg {NS}{attrs}>{body}</svg>".encode()


def verdict(data: bytes) -> dict[str, list[bool]]:
    found: dict[str, list[bool]] = {}
    for f in ContentValidator().validate(UploadInput("a.svg", data)):
        found.setdefault(f.check, []).append(f.passed)
    return found


def is_flagged(data: bytes) -> bool:
    v = verdict(data)
    return False in v.get("svg_script", []) or False in v.get("svg_encoding", [])


HOSTILE = {
    # event handler attributes, any name, any spacing, any case
    "space_before_equals": svg("", ' onload ="alert(1)"'),
    "newline_before_equals": svg("", ' onload\n=\n"alert(1)"'),
    "uppercase": svg("", ' ONLOAD="alert(1)"'),
    "onbegin": svg('<animate onbegin="alert(1)" attributeName="x" dur="1s"/>'),
    "onfocusin": svg('<rect onfocusin="alert(1)"/>'),
    "after_slash": b'<svg xmlns="http://www.w3.org/2000/svg"/onload="alert(1)"></svg>',
    "after_quote": svg('<rect x="1"onclick="alert(1)"/>'),
    "unquoted": svg("<rect onclick=alert(1) />"),
    # script elements under a namespace prefix
    "prefixed_script": svg(
        "<x:script>alert(1)</x:script>", ' xmlns:x="http://www.w3.org/2000/svg"'
    ),
    "svg_prefix_script": b'<svg:svg xmlns:svg="http://www.w3.org/2000/svg">'
    b"<svg:script>alert(1)</svg:script></svg:svg>",
    # elements that embed other documents
    "foreign_object": svg(
        '<foreignObject><iframe xmlns="http://www.w3.org/1999/xhtml" '
        'srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"/></foreignObject>'
    ),
    "iframe": svg('<iframe src="https://evil.example/"/>'),
    "embed": svg('<embed src="x.swf"/>'),
    "object": svg('<object data="x.html"/>'),
    "handler": svg('<handler type="application/ecmascript">alert(1)</handler>'),
    # javascript: hidden from a plain byte search
    "decimal_reference": svg('<a><set attributeName="href" to="&#106;avascript:alert(1)"/></a>'),
    "hex_reference": svg('<a><set attributeName="href" to="&#x6A;avascript:alert(1)"/></a>'),
    "padded_reference": svg('<a><set attributeName="href" to="&#0000106;avascript:1"/></a>'),
    "tab_inside": svg('<a><set attributeName="href" to="java\tscript:alert(1)"/></a>'),
    "tab_reference": svg('<a><set attributeName="href" to="java&#9;script:alert(1)"/></a>'),
    "animate_values": svg('<a><animate attributeName="href" values="javascript:alert(1)"/></a>'),
    "vbscript": svg('<a><set attributeName="href" to="vbscript:msgbox(1)"/></a>'),
    # declarations and style sheets
    "entity": svg(
        "<text>&x;</text>",
        prolog='<!DOCTYPE svg [<!ENTITY x "&#60;script&#62;alert(1)&#60;/script&#62;">]>',
    ),
    "xml_stylesheet": svg("", prolog='<?xml-stylesheet type="text/xsl" href="evil.xsl"?>'),
    # encodings the byte scan cannot read
    "utf7": svg(
        "+ADw-script+AD4-alert(1)+ADw-/script+AD4-",
        prolog='<?xml version="1.0" encoding="UTF-7"?>',
    ),
    "unknown_encoding": svg("", prolog='<?xml version="1.0" encoding="x-unknown"?>'),
}

BENIGN = {
    "plain": svg('<circle cx="5" cy="5" r="5" fill="red"/>'),
    "xml_declaration": svg("<rect/>", prolog='<?xml version="1.0" encoding="UTF-8"?>'),
    "latin1": svg("<rect/>", prolog="<?xml version='1.0' encoding='ISO-8859-1'?>"),
    "public_doctype": svg(
        "<rect/>",
        prolog='<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
        '"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">',
    ),
    "text_with_references": svg("<text>&#169; 2026 &amp; &lt;b&gt; &#xA0;</text>"),
    "words_like_handlers": svg("<text>Turn it on = done; icon=star; button online</text>"),
    "data_attribute": svg('<rect data-onclick="x" aria-controls="y"/>'),
    "fragment_href": svg('<defs><circle id="c"/></defs><use href="#c"/>'),
    "style": svg("<style>.a{fill:#ff0;font-family:sans-serif}</style><rect class='a'/>"),
    "inkscape": svg(
        '<path inkscape:connector-curvature="0" sodipodi:nodetypes="cc" d="M0 0L1 1"/>',
        ' xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape"'
        ' xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd"',
    ),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_svg_is_flagged(name):
    assert is_flagged(HOSTILE[name]), name


@pytest.mark.parametrize("name", BENIGN)
def test_benign_svg_passes(name):
    assert verdict(BENIGN[name]) == {"svg_script": [True]}, name
