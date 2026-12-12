"""More server-side and Windows-launchable extensions are on the built-in list, and the console
and port-zero device names count as reserved."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel

DEFAULT = UploadSentinel(check_content=False, check_magic_bytes=False)
NEW = [".svc", ".soap", ".rem", ".axd", ".xamlx", ".master", ".mht", ".mhtml", ".url", ".chm",
       ".hlp", ".sct", ".jnlp", ".application", ".appref-ms", ".msp", ".mst", ".gadget", ".ws",
       ".ade", ".adp"]  # fmt: skip


@pytest.mark.parametrize("ext", NEW)
def test_the_built_in_list_blocks(ext):
    result = DEFAULT.validate_bytes(b"x", "report" + ext.upper())
    assert any(f.check == "extension_blocklist" and not f.passed for f in result.findings)


@pytest.mark.parametrize("name", ["CONIN$", "conout$.txt", "COM0.txt", "lpt0 .log"])
def test_console_and_port_zero_names_are_reserved(name):
    result = UploadSentinel(allowed_extensions=[".txt", ".log", ""]).validate_bytes(b"x", name)
    assert any(f.check == "reserved_name" and not f.passed for f in result.findings)
