"""Opt-in block_active_content: relationship types are compared as Office resolves them.

The type is a URI: Office compares it ignoring ASCII case, percent-encoding, a query or
fragment and a trailing slash, so all of these spellings must be found. A Type or TargetMode
attribute in another case or namespace cannot be judged, so it fails.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".docx", ".xlsx"], block_active_content=True)
RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
MS = "http://schemas.microsoft.com/office/2006/relationships/"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"


def package(relationship: str) -> bytes:
    files = {
        "[Content_Types].xml": f'<Types xmlns="{TYPES}"><Default Extension="xml" '
        'ContentType="application/xml"/></Types>',
        "_rels/.rels": f'<Relationships xmlns="{RELS}"><Relationship Id="d" '
        f'Type="{OFFICE}officeDocument" Target="word/document.xml"/></Relationships>',
        "word/_rels/document.xml.rels": f'<Relationships xmlns="{RELS}">{relationship}'
        "</Relationships>",
        "word/document.xml": "<document/>",
        "word/x.dat": "x",
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, body in files.items():
            z.writestr(n, body)
    return out.getvalue()


def active(relationship: str) -> bool:
    findings = ON.validate_bytes(package(relationship), "a.docx").findings
    found = [f for f in findings if f.check == "active_content"]
    assert len(found) == 1
    return not found[0].passed


def rel(kind: str, extra: str = "", attr: str = "Type") -> str:
    return f'<Relationship Id="r9" {attr}="{kind}" Target="x.dat" {extra}/>'


@pytest.mark.parametrize(
    "kind",
    [
        MS + "VBAPROJECT",
        MS + "vbaProject?",
        MS + "vbaProject?x=1",
        MS + "vbaProject#",
        MS + "vbaProject#frag",
        MS + "vbaProject/",
        MS + "vbaProject//",
        MS + "vba%50roject",
        MS + "%76%62%61%50%72%6f%6a%65%63%74",
        MS + "vbaProject%2F",
        MS + "vbaProject%20",
    ],
)
def test_macro_type_spelled_differently_fails(kind):
    assert active(rel(kind))


def test_external_type_spelled_differently_fails():
    kind = OFFICE + "attached%54emplate/?x#y"
    assert active(rel(kind, 'TargetMode="External"'))


@pytest.mark.parametrize(
    "kind",
    [OFFICE + "dialogsheet", MS + "attachedToolbars", MS + "vbaProjectSignature"],
)
def test_more_macro_types_fail(kind):
    assert active(rel(kind))


@pytest.mark.parametrize(
    "relationship",
    [
        rel(MS + "vbaProject", attr="TYPE"),
        rel(MS + "vbaProject", attr="type"),
        rel(OFFICE + "hyperlink", 'targetmode="External"'),
        f'<Relationship xmlns:o="urn:x" Id="r9" o:Type="{MS}vbaProject" Target="x.dat"/>',
    ],
)
def test_attribute_in_another_case_or_namespace_fails(relationship):
    assert active(relationship)


@pytest.mark.parametrize(
    "relationship",
    [
        rel(OFFICE + "hyperlink", 'TargetMode="External"'),
        rel(OFFICE + "image"),
        rel("http://schemas.microsoft.com/office/2006/relationships/ui/extensibility"),
        rel(MS + "vbaProjectX"),
    ],
)
def test_ordinary_relationships_pass(relationship):
    assert not active(relationship)


def test_overlong_type_fails():
    assert active(rel("x" * 4097))


def test_type_at_the_length_limit_is_judged():
    assert not active(rel(OFFICE + "image" + " " * (4096 - len(OFFICE + "image"))))
