"""Opt-in block_active_content: an ActiveX control is found by what it is (its relationship
type, its content type or its ``ocx`` element), wherever the package stores the part."""

from __future__ import annotations

import io
import zipfile

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".docx"], block_active_content=True)
RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
MS = "http://schemas.microsoft.com/office/2006/relationships/"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
AX = "http://schemas.microsoft.com/office/2006/activeX"
OCX = (
    f'<ax:ocx xmlns:ax="{AX}" ax:classid="{{8856F961-340A-11D0-A96B-00C04FD705A2}}" '
    'ax:persistence="persistPropertyBag"><ax:ocxPr ax:name="a" ax:value="b"/></ax:ocx>'
)


def package(rel: str = "", content_type: str = "application/xml", part: str = "<c/>") -> bytes:
    files = {
        "[Content_Types].xml": f'<Types xmlns="{TYPES}"><Default Extension="xml" '
        f'ContentType="application/xml"/><Override PartName="/word/ctl/c1.xml" '
        f'ContentType="{content_type}"/></Types>',
        "word/_rels/document.xml.rels": f'<Relationships xmlns="{RELS}">{rel}</Relationships>',
        "word/document.xml": "<document/>",
        "word/ctl/c1.xml": part,
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)
    return out.getvalue()


def active(data: bytes) -> bool:
    found = [f for f in ON.validate_bytes(data, "a.docx").findings if f.check == "active_content"]
    assert len(found) == 1
    return not found[0].passed


def test_a_plain_package_with_these_part_names_passes() -> None:
    assert not active(package())
    assert not active(package(f'<Relationship Id="r" Type="{OFFICE}ctrlProp" Target="x.xml"/>'))


@pytest.mark.parametrize(
    "kind",
    [
        OFFICE + "control",
        OFFICE + "CONTROL/",
        MS + "activeXControlBinary",
        MS + "activexcontrolbinary?x",
    ],
)
def test_control_relationship_under_any_part_name(kind: str) -> None:
    assert active(package(f'<Relationship Id="r" Type="{kind}" Target="ctl/c1.xml"/>'))


@pytest.mark.parametrize(
    "content_type", ["application/vnd.ms-office.activeX+xml", "application/vnd.ms-office.ACTIVEX"]
)
def test_control_content_type_under_any_part_name(content_type: str) -> None:
    assert active(package(content_type=content_type))


def test_ocx_element_in_any_part() -> None:
    assert active(package(part=OCX))
    assert active(package(part=OCX.replace("ax:", "q:").replace("xmlns:ax", "xmlns:q")))
    assert not active(package(part="<ocx/>"))  # another element that only shares the name


def test_time_is_proportional_to_the_part() -> None:
    def run(n: int) -> None:
        ON.validate_bytes(package(part="<a>" + "<ocx/>" * n + "</a>"), "a.docx")

    assert_proportional(run, 40_000, 80_000)
