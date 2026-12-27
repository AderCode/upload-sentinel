"""More types on the built-in list, and names in the form of a Windows short (8.3) name."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.validators.filename import is_short_name

SVG = b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"/>'
ADDED = [
    ".svgz",
    ".hxt",
    ".dqy",
    ".oqy",
    ".rqy",
    ".odc",
    ".rdp",
    ".inetloc",
    ".fileloc",
    ".webloc",
    ".scpt",
    ".applescript",
    ".terminal",
    ".mpkg",
    ".rpm",
    ".ipa",
    ".ear",
    ".class",
    ".pyz",
    ".pyzw",
    ".pyo",
    ".pyd",
    ".dylib",
    ".cjs",
    ".fcgi",
    ".psc1",
    ".theme",
    ".themepack",
    ".deskthemepack",
    ".website",
    ".vsix",
    ".xpi",
    ".crx",
    ".mde",
    ".accde",
    ".wll",
    ".xla",
    ".job",
    ".udl",
]


def failed(name: str, data: bytes = b"x", **options: object) -> set[str]:
    result = UploadSentinel(**options).validate_bytes(data, name)  # type: ignore[arg-type]
    return {f.check for f in result.findings if not f.passed}


def zip_of(name: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, "x")
    return buf.getvalue()


@pytest.mark.parametrize("ext", ADDED)
def test_type_is_on_the_built_in_list(ext: str) -> None:
    assert "extension_blocklist" in failed("x" + ext)
    assert "double_extension" in failed(f"x{ext}.txt")
    assert "archive_dangerous_contents" in failed("a.zip", zip_of("x" + ext))


def test_php_ini_is_a_server_configuration_name() -> None:
    assert "extension_blocklist" in failed("php.ini")
    assert "extension_allowlist" in failed("PHP.INI", allowed_extensions=[".ini"])
    assert "archive_dangerous_contents" in failed("a.zip", zip_of("conf/php.ini"))


def test_an_svg_named_svgz_gets_the_svg_scan() -> None:
    assert "svg_script" in failed("x.svgz", SVG, allowed_extensions=[".svgz"])


@pytest.mark.parametrize(
    "name", ["WEB~1.CON", "HTACCE~1", "shell~1.php", "A~1", "progr~12.txt", "ABCD~123.x"]
)
def test_short_name_form_fails(name: str) -> None:
    assert is_short_name(name)
    assert "reserved_name" in failed(name)
    assert "archive_unsafe_names" in failed("a.zip", zip_of("d/" + name))


@pytest.mark.parametrize(
    "name",
    [
        "notes~.txt",
        "~1.txt",
        "a~b.txt",
        "report~1final.txt",
        "longername~1.txt",
        "~$doc.docx",
        "ABCDE~123.x",
    ],
)
def test_other_names_with_a_tilde_are_not_short_names(name: str) -> None:
    assert not is_short_name(name)
    assert "reserved_name" not in failed(name)
