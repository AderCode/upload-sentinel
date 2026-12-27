"""Opt-in block_active_content: OpenDocument packages and flat files are held to one rule
for scripts and macro bindings, and the empty holders LibreOffice writes in every document
are not scripts."""

from __future__ import annotations

import io
import zipfile

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".odt", ".fodt"], block_active_content=True)
NS = (
    'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    'xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0" '
    'xmlns:ooo="http://openoffice.org/2004/office" xmlns:xlink="http://www.w3.org/1999/xlink"'
)
# As LibreOffice writes them in a document with no macros: in a package, and in a flat file.
EMPTY = "<office:scripts/>"
EMPTY_FLAT = (
    '<office:scripts>\n <office:script script:language="ooo:Basic">\n  <ooo:libraries/>\n'
    " </office:script>\n</office:scripts>"
)
BINDING = (
    "<office:scripts><office:event-listeners><script:event-listener "
    'script:language="ooo:script" script:event-name="dom:load" '
    'xlink:href="vnd.sun.star.script:Lib.Mod.Main?language=Basic&amp;location=application"/>'
    "</office:event-listeners></office:scripts>"
)
MODULE = (
    '<office:scripts><office:script script:language="ooo:Basic"><ooo:libraries>'
    '<ooo:library-embedded ooo:name="Standard"><ooo:module ooo:name="M"><ooo:source-code>'
    "Sub Main\nEnd Sub</ooo:source-code></ooo:module></ooo:library-embedded></ooo:libraries>"
    "</office:script></office:scripts>"
)
TEXT = '<office:scripts><office:script script:language="x">run()</office:script></office:scripts>'
ACTIVE = [BINDING, MODULE, TEXT, "<office:body><script:event-listener/></office:body>"]


def content(scripts: str, root: str = "document-content") -> bytes:
    return f"<office:{root} {NS}>{scripts}<office:body/></office:{root}>".encode()


def package(*parts: tuple[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        for name, body in parts:
            z.writestr(name, body)
    return out.getvalue()


def active(data: bytes, name: str) -> bool:
    found = [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]
    assert len(found) == 1
    return not found[0].passed


@pytest.mark.parametrize("scripts", ACTIVE)
def test_scripts_in_a_package_part_fail(scripts: str) -> None:
    assert active(package(("content.xml", content(scripts))), "a.odt")
    assert active(package(("content.xml", content("")), ("Obj 1/x.XML", content(scripts))), "a.odt")
    assert active(content(scripts, "document"), "a.fodt")


def test_the_empty_holders_of_a_document_without_macros_pass() -> None:
    old_manifest = (
        b'<!DOCTYPE manifest:manifest PUBLIC "-//OpenOffice.org//DTD Manifest 1.0//EN" '
        b'"Manifest.dtd"><manifest:manifest xmlns:manifest="urn:x"/>'
    )
    parts = (("content.xml", content(EMPTY)), ("META-INF/manifest.xml", old_manifest))
    assert not active(package(*parts, ("Configurations2/a/current.xml", b"")), "a.odt")
    assert not active(content(EMPTY_FLAT, "document"), "a.fodt")
    assert not active(content(EMPTY, "document"), "a.fodt")


@pytest.mark.parametrize(
    "part",
    [
        b"<a><b></a>",
        b'<!DOCTYPE a [<!ENTITY e "x">]><a/>',
        b"<!DOCTYPE a [ ]><a/>",
        b"\xff\xfe<a/>",
    ],
)
def test_a_part_that_cannot_be_read_fails(part: bytes) -> None:
    assert active(package(("content.xml", content("")), ("styles.xml", part)), "a.odt")


def test_time_is_proportional_to_the_part() -> None:
    def run(n: int) -> None:
        body = "<office:scripts>" + "<office:script/> x" * 0 + "<ooo:libraries/>" * n
        ON.validate_bytes(package(("content.xml", content(body + "</office:scripts>"))), "a.odt")

    assert_proportional(run, 100_000, 200_000)
