"""OpenDocument packages are recognised however their entry names are spelled (./, //, \\),
and a flat OpenDocument file (one XML file) with scripts fails under block_active_content."""

from __future__ import annotations

import io
import zipfile

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.validators.active_content import flat_odf_active_content

ON = UploadSentinel(allowed_extensions=[".odt", ".fodt", ".txt"], block_active_content=True)
NS = (
    b'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    b'xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0"'
)


def _active(data: bytes, name: str):
    return [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]


def _zip(*entries: tuple[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, body in entries:
            z.writestr(name, body)
    return out.getvalue()


@pytest.mark.parametrize(
    "entries",
    [
        [("META-INF//manifest.xml", b"<m/>"), ("Basic/Standard/M.xml", b"<m/>")],
        [("META-INF\\manifest.xml", b"<m/>"), ("Basic/Standard/M.xml", b"<m/>")],
        [("mimetype", b"application/vnd.oasis.opendocument.text"), ("./Basic/M.xml", b"<m/>")],
    ],
)
def test_odf_macros_are_found_however_names_are_spelled(entries):
    found = _active(_zip(*entries), "a.odt")
    assert len(found) == 1 and not found[0].passed


@pytest.mark.parametrize("name", ["a.fodt", "a.txt"])
def test_a_flat_odf_with_scripts_fails(name):
    data = (
        b'<?xml version="1.0"?><office:document ' + NS + b"><office:scripts><office:script>"
        b"<m/></office:script></office:scripts><office:body/></office:document>"
    )
    found = _active(data, name)
    assert len(found) == 1 and not found[0].passed


def test_an_event_binding_counts():
    data = (
        b"<office:document " + NS + b"><office:body><script:event-listener/></office:body>"
        b"</office:document>"
    )
    assert _active(data, "a.fodt")[0].passed is False


def test_a_clean_flat_odf_passes_and_other_xml_is_not_one():
    clean = b"<office:document " + NS + b"><office:body/></office:document>"
    assert [f.passed for f in _active(clean, "a.txt")] == [True]
    other = b"<note " + NS + b"><office:scripts/></note>"
    assert flat_odf_active_content(other, ".txt") == (False, None)


def test_parsing_a_flat_odf_is_linear():
    def make(n: int) -> bytes:
        data = b"<office:document " + NS + b"><office:body>" + b"<p>x</p>" * n
        return data + b"</office:body></office:document>"

    small, large = make(100_000), make(200_000)
    assert_proportional(flat_odf_active_content, small, large, ".fodt")
