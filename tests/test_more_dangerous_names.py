"""More server-side and Windows-launchable extensions are on the built-in list, and the console
and port-zero device names count as reserved."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel, _spec

DEFAULT = UploadSentinel(check_content=False, check_magic_bytes=False)
NEW = [".svc", ".soap", ".rem", ".axd", ".xamlx", ".master", ".mht", ".mhtml", ".url", ".chm",
       ".hlp", ".sct", ".jnlp", ".application", ".appref-ms", ".msp", ".mst", ".gadget", ".ws",
       ".ade", ".adp", ".xll", ".iqy", ".slk", ".settingcontent-ms", ".docm", ".xlsm", ".pptm",
       ".one", ".iso", ".img", ".vhd", ".vhdx", ".msix", ".appx", ".appxbundle", ".msixbundle",
       ".desktop", ".command", ".apk", ".dotm", ".xltm", ".xlam", ".potm", ".ppsm", ".ppam",
       ".sldm", ".appinstaller", ".library-ms", ".searchconnector-ms", ".diagcab", ".xbap", ".inf",
       ".dmg", ".pkg", ".appimage"]  # fmt: skip
# Script, component and native-code types for browsers, web servers and desktops.
NEW_SCRIPTING = [".htc", ".xbl", ".dhtml", ".jhtml", ".rhtml", ".erb", ".lasso", ".cfswf", ".php9",
                 ".pgif", ".asis", ".pyw", ".pyc", ".ksh", ".zsh", ".csh", ".ps2", ".vbscript",
                 ".wsb", ".xaml", ".xap", ".elf", ".so", ".sys", ".ocx", ".run"]  # fmt: skip


@pytest.mark.parametrize("ext", NEW + NEW_SCRIPTING)
def test_the_built_in_list_blocks(ext):
    result = DEFAULT.validate_bytes(b"x", "report" + ext.upper())
    assert any(f.check == "extension_blocklist" and not f.passed for f in result.findings)


# Types the library knows (a Content-Type mapping or a signature) that the built-in list must
# leave alone: all of them except the HTML-like types, which it blocks on purpose.
SUPPORTED = sorted((set(_spec.mime_types()) | set(_spec.signatures())) - {".html", ".svg"})


@pytest.mark.parametrize("ext", [*SUPPORTED, ".xml", ".xlsb", ".odt", ".ods", ".odp", ".epub"])
def test_the_built_in_list_leaves_supported_types_alone(ext):
    result = DEFAULT.validate_bytes(b"x", "report" + ext)
    assert not any(f.check == "extension_blocklist" and not f.passed for f in result.findings)


@pytest.mark.parametrize("name", ["CONIN$", "conout$.txt", "COM0.txt", "lpt0 .log"])
def test_console_and_port_zero_names_are_reserved(name):
    result = UploadSentinel(allowed_extensions=[".txt", ".log", ""]).validate_bytes(b"x", name)
    assert any(f.check == "reserved_name" and not f.passed for f in result.findings)
