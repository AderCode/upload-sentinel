"""An animation of an href is found with character references decoded, and then every animation
value in the file is judged, read with character references decoded too."""

from __future__ import annotations

import time

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".svg"])
H = '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'


def _passes(body: str) -> bool:
    return S.validate_bytes((H + body + "</svg>").encode(), "a.svg").passed


@pytest.mark.parametrize("name", ["&#x68;ref", "hre&#102;", "xlink&#58;href", " href "])
def test_an_href_animation_is_found_however_it_is_spelled(name):
    assert not _passes(
        f'<a href="#x"><set attributeName="{name}" to="https://example.invalid/"/></a>'
    )


def test_values_before_the_attribute_name_count_too():
    assert not _passes('<a href="#x"><set to="https://example.invalid/" attributeName="href"/></a>')


def test_a_quoted_greater_than_does_not_end_the_tag():
    assert not _passes(
        '<a href="#x"><set x="a>b" attributeName="href" to="//example.invalid"/></a>'
    )


@pytest.mark.parametrize("between", ['x="&#60;"', 'x="&#34;>"', 'x="<"', "x='<y' "])
def test_values_count_however_the_tag_around_them_is_spelled(between):
    # Once a file animates an href, every animation value in it is judged.
    assert not _passes(
        f'<a href="#x"><set to="https://example.invalid/" {between} attributeName="href"/></a>'
    )
    assert not _passes(
        f'<a href="#x"><set attributeName="href" {between} to="https://example.invalid/"/></a>'
    )


def test_a_value_written_as_a_reference_to_a_fragment_is_a_fragment():
    assert _passes('<use href="#a"><set attributeName="href" to="&#35;b"/></use>')


def test_href_fragments_still_pass():
    assert _passes('<use href="#a"><animate attributeName="href" values="#a;#b"/></use>')


def _cpu(data: bytes) -> float:
    start = time.process_time()
    S.validate_bytes(data, "a.svg")
    return time.process_time() - start


@pytest.mark.parametrize(
    "unit",
    [b' attributeName="href"', b'<set attributeName="href" x="', b"<a '" * 2],
)
def test_finding_href_animations_is_linear(unit):
    def make(n: int) -> bytes:
        return H.encode() + unit * (n // len(unit))

    assert _cpu(make(4_000_000)) < 3 * max(_cpu(make(2_000_000)), 0.1)
