"""content_disposition() builds a safe header for serving a file (ASVS 5.4.1, 5.4.2)."""

from __future__ import annotations

import re
from email.message import Message
from urllib.parse import unquote

import pytest

from upload_sentinel.sanitizers import content_disposition

TOKEN_SAFE = re.compile(r"^[\x20-\x7e]*$")


def _params(value: str) -> dict[str, str]:
    m = Message()
    m["Content-Disposition"] = value
    return dict(m.get_params(header="Content-Disposition")[1:])


def test_plain_name():
    assert content_disposition("report.pdf") == 'attachment; filename="report.pdf"'


def test_inline():
    assert content_disposition("a.png", inline=True) == 'inline; filename="a.png"'


@pytest.mark.parametrize(
    "name",
    [
        "a\r\nSet-Cookie: x=1.pdf",
        'he said "hi".pdf',
        "back\\slash.pdf",
        "../../etc/passwd",
        "a‮fdp.exe",
        "tab\there.txt",
        "",
        "CON.txt",
        "x" * 1000 + ".pdf",
    ],
)
def test_hostile_names_give_a_single_safe_header(name):
    value = content_disposition(name)
    assert TOKEN_SAFE.match(value), repr(value)  # printable ASCII only: no CR, LF, controls
    params = _params(value)
    assert set(params) <= {"filename", "filename*"}
    fallback = params["filename"]
    assert fallback and not set(fallback) & set('"\\/\r\n')


def test_non_ascii_name_gets_an_encoded_form_and_an_ascii_fallback():
    value = content_disposition("résumé 日本.pdf")
    assert TOKEN_SAFE.match(value)
    m = re.search(r"filename\*=UTF-8''([^;]+)", value)
    assert m and unquote(m[1]) == "résumé 日本.pdf"
    fallback = re.search(r'filename="([^"]*)"', value)[1]
    assert fallback.isascii() and fallback.endswith(".pdf")


def test_semicolons_stay_inside_the_quoted_name():
    params = _params(content_disposition("x;y=z.pdf"))
    assert params["filename"] == "x;y=z.pdf"
