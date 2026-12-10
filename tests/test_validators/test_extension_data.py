"""Dangerous extensions and file names, and extensions cut at ";" or ":".

Hostile inputs: extensions that run on common servers but were missing from the built-in list
(``.phar``, ``.cfm``, ``.config``...), server configuration files named by their whole name
(``.htaccess``, ``.user.ini``), and segments that a server cuts at ``;`` (IIS) or ``:`` (NTFS
streams). The cut only ever tightens a check: it applies to the blocklist and the double-extension
check, never to the allowlist, so ``a.jpg;.php`` cannot pass as ``.jpg``.
"""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel

JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")


def failed(sentinel, name, data=b"x"):
    return {f.check for f in sentinel.validate_bytes(data, name).failed_checks}


BLOCKLIST = UploadSentinel(check_magic_bytes=False, check_content=False, sanitize_filename=False)
ALLOW_JPG = UploadSentinel(allowed_extensions=[".jpg", ".ini", ".txt"], sanitize_filename=False)


@pytest.mark.parametrize(
    "name",
    ["shell.phar", "shell.php8", "shell.phtm", "x.inc", "x.cfm", "x.cshtml", "web.config", "x.js"],
)
def test_server_side_extensions_are_blocked(name):
    assert "extension_blocklist" in failed(BLOCKLIST, name)


@pytest.mark.parametrize("name", [".htaccess", ".HTACCESS", ".user.ini", ".htpasswd", ".htaccess."])
def test_server_config_files_are_blocked(name):
    assert "extension_blocklist" in failed(BLOCKLIST, name)


def test_server_config_files_fail_even_when_their_extension_is_allowed():
    assert "extension_allowlist" in failed(ALLOW_JPG, ".user.ini")


@pytest.mark.parametrize(
    "name", ["shell.phar.jpg", "shell.asp;.jpg", "shell.php;x.jpg", "a.php:x.jpg"]
)
def test_dangerous_inner_segments_are_caught(name):
    assert "double_extension" in failed(ALLOW_JPG, name, JPEG)


@pytest.mark.parametrize("name", ["shell.php;x", "shell.php::$DATA"])
def test_blocklist_cuts_the_extension_at_a_separator(name):
    assert "extension_blocklist" in failed(BLOCKLIST, name)


@pytest.mark.parametrize("name", ["a.jpg;.php", "a.jpg::$DATA", "a.jpg;"])
def test_the_allowlist_never_cuts(name):
    assert "extension_allowlist" in failed(ALLOW_JPG, name, JPEG)


@pytest.mark.parametrize("name", ["photo.jpg", "notes.txt", "settings.ini", "archive.tar.gz"])
def test_ordinary_names_still_pass(name):
    assert not failed(BLOCKLIST, name)


@pytest.mark.parametrize("entry", ["site/.htaccess", "shell.phar", "x.asp;x", "x.php::$DATA"])
def test_archives_flag_the_same_entries(entry):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", b"hi")
        z.writestr(entry, b"x")
    sentinel = UploadSentinel(allowed_extensions=[".zip"])
    assert "archive_dangerous_contents" in failed(sentinel, "a.zip", buf.getvalue())


@pytest.mark.parametrize(
    "entry", ["shell.php.jpg", "dir/shell.PHP.png", "x.asp;.txt", "a.phar.txt", "a.php%00.jpg"]
)
def test_archive_entries_get_the_double_extension_check(entry):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", b"hi")
        z.writestr(entry, b"x")
    sentinel = UploadSentinel(allowed_extensions=[".zip"])
    assert "archive_dangerous_contents" in failed(sentinel, "a.zip", buf.getvalue())


@pytest.mark.parametrize("entry", ["archive.tar.gz", "v1.2.3.txt", "photo.final.jpg"])
def test_harmless_multi_dot_entries_still_pass(entry):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(entry, b"x")
    sentinel = UploadSentinel(allowed_extensions=[".zip"])
    assert "archive_dangerous_contents" not in failed(sentinel, "a.zip", buf.getvalue())
