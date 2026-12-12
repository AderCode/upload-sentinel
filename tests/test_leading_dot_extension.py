"""A name that is only a dot and a word (".php") is treated as having that extension wherever
that is stricter: the blocklist, archive entries, magic bytes and content dispatch. The
allowlist still never accepts a name with no ordinary extension."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel


def _failed(result):
    return {f.check for f in result.failed_checks}


@pytest.mark.parametrize(
    "name,ext",
    [(".php", ".php"), (".PHP", ".php"), (".php. ", ".php"), (".bashrc", ".bashrc"),
     ("a.php", ".php"), ("a", ""), (".", ""), ("..", ""), ("", "")],
)  # fmt: skip
def test_type_ext(name, ext):
    from upload_sentinel.textutil import split_ext, type_ext

    assert type_ext(name) == ext
    if not name.rstrip(". ").startswith("."):
        assert split_ext(name)[1] == ext  # only the leading-dot case differs


@pytest.mark.parametrize("name", [".php", ".phtml", ".jsp", ".aspx", ".html", ".svg"])
def test_the_default_blocklist_refuses_a_dot_only_name(name):
    result = UploadSentinel().validate_bytes(b"<?php system($_GET[0]); ?>", name)
    assert not result.passed
    assert "extension_blocklist" in _failed(result)


def test_an_archive_entry_named_only_dot_php_is_dangerous():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("uploads/.php", b"<?php ?>")
    result = UploadSentinel(allowed_extensions=[".zip"]).validate_bytes(b.getvalue(), "a.zip")
    assert "archive_dangerous_contents" in _failed(result)


def test_a_dot_svg_name_gets_the_svg_scan():
    s = UploadSentinel(allowed_extensions=[".png"])  # the allowlist decision is unchanged
    result = s.validate_bytes(b"<svg onload='alert(1)'/>", ".svg")
    assert {"svg_script", "extension_allowlist"} <= _failed(result)


def test_the_allowlist_still_refuses_a_dot_only_name():
    result = UploadSentinel(allowed_extensions=[".png"]).validate_bytes(b"\x89PNG", ".png")
    assert "extension_allowlist" in _failed(result)
