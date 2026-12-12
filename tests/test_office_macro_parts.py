"""Opt-in block_active_content: a VBA project or an Excel 4.0 macro sheet fails however its part
is named, found by its relationship type, its content type or (macro sheets) its folder."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel

ON = UploadSentinel(allowed_extensions=[".docx", ".xlsx"], block_active_content=True)
RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_DOC = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
MS_RELS = "http://schemas.microsoft.com/office/2006/relationships/"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"


def package(main: str, parts: dict[str, str | bytes], overrides=(), defaults=(), rels=()) -> bytes:
    types = "".join(f'<Default Extension="{e}" ContentType="{t}"/>' for e, t in defaults)
    types += "".join(f'<Override PartName="/{n}" ContentType="{t}"/>' for n, t in overrides)
    main_rels = "".join(
        f'<Relationship Id="r{i}" Type="{t}" Target="{target}"/>'
        for i, (t, target) in enumerate(rels)
    )
    folder, _, name = main.rpartition("/")
    files = {
        "[Content_Types].xml": f'<Types xmlns="{TYPES}"><Default Extension="xml" '
        f'ContentType="application/xml"/>{types}</Types>',
        "_rels/.rels": f'<Relationships xmlns="{RELS}"><Relationship Id="d" Type="{OFFICE_DOC}" '
        f'Target="{main}"/></Relationships>',
        f"{folder}/_rels/{name}.rels": f'<Relationships xmlns="{RELS}">{main_rels}</Relationships>',
        main: "<document/>",
        **parts,
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, body in files.items():
            z.writestr(n, body)
    return out.getvalue()


def active(data: bytes, name: str) -> bool:
    found = [f for f in ON.validate_bytes(data, name).findings if f.check == "active_content"]
    return len(found) == 1 and not found[0].passed and found[0].severity.value == "high"


BLOB = {"word/vbaBlob.bin": b"\xcf\xad\x12\xfe project"}


def test_a_vba_project_under_another_name_is_found_by_its_relationship():
    data = package("word/document.xml", BLOB, rels=[(MS_RELS + "vbaProject", "vbaBlob.bin")])
    assert active(data, "a.docx")


def test_a_vba_project_under_another_name_is_found_by_its_content_type():
    vba = "application/vnd.ms-office.vbaProject"
    assert active(
        package("word/document.xml", BLOB, overrides=[("word/vbaBlob.bin", vba)]), "a.docx"
    )
    assert active(package("word/document.xml", BLOB, defaults=[("bin", vba)]), "a.docx")


SHEET = {"xl/m/s1.xml": "<macrosheet/>"}


@pytest.mark.parametrize("kind", ["xlMacrosheet", "xlIntlMacrosheet"])
def test_a_macro_sheet_is_found_by_its_relationship(kind):
    assert active(package("xl/workbook.xml", SHEET, rels=[(MS_RELS + kind, "m/s1.xml")]), "a.xlsx")


@pytest.mark.parametrize("kind", ["macrosheet", "intlmacrosheet"])
def test_a_macro_sheet_is_found_by_its_content_type(kind):
    t = f"application/vnd.ms-excel.{kind}+xml"
    assert active(package("xl/workbook.xml", SHEET, overrides=[("xl/m/s1.xml", t)]), "a.xlsx")


def test_a_macro_sheet_is_found_by_its_folder():
    data = package("xl/workbook.xml", {"xl/macrosheets/sheet1.xml": "<macrosheet/>"})
    assert active(data, "a.xlsx")


def test_an_ordinary_package_passes():
    found = [
        f
        for f in ON.validate_bytes(package("word/document.xml", {}), "a.docx").findings
        if f.check == "active_content"
    ]
    assert [f.passed for f in found] == [True]
