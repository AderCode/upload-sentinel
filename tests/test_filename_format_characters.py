"""Every format character (Unicode category Cf), and the line and paragraph separators, fail
dangerous_characters: they are invisible, so a name can show something else than it is."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".pdf"], check_magic_bytes=False, check_content=False)
# Both ends of every range added for Unicode 15.1's format characters and separators (a fixed
# list: newer Pythons know newer Unicode versions, which may add format characters).
INVISIBLE = [0x600, 0x605, 0x6DD, 0x70F, 0x890, 0x891, 0x8E2, 0x2028, 0x2029, 0x110BD,
             0x110CD, 0x13430, 0x1343F, 0x1BCA0, 0x1BCA3, 0x1D173, 0x1D17A, 0xE0000, 0xE0001,
             0xE007F]  # fmt: skip


def test_every_format_character_fails():
    passed = [
        hex(c)
        for c in INVISIBLE
        if not any(
            f.check == "dangerous_characters" and not f.passed
            for f in S.validate_bytes(b"x", f"inv{chr(c)}oice.pdf").findings
        )
    ]
    assert passed == []


@pytest.mark.parametrize("name", ["résumé.pdf", "отчёт.pdf", "報告.pdf", "تقرير.pdf"])
def test_ordinary_non_ascii_names_still_pass(name):
    assert not any(
        f.check == "dangerous_characters" and not f.passed
        for f in S.validate_bytes(b"x", name).findings
    )
