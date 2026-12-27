"""Extension rules judge a name under each form an application may store it as.

An application often cleans a name before storing it: it trims white space, percent-decodes,
normalises Unicode, or drops the characters it does not allow. The extension checks must reach
the same verdict for the name sent and for those forms.
"""

from __future__ import annotations

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.sanitizers.filename import sanitize_filename
from upload_sentinel.textutil import stored_forms

GIF = b"GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"


def failed(name: str, data: bytes = b"x", **options: object) -> set[str]:
    result = UploadSentinel(**options).validate_bytes(data, name)  # type: ignore[arg-type]
    stops = ("critical", "high")
    return {f.check for f in result.findings if not f.passed and f.severity.value in stops}


@pytest.mark.parametrize(
    "name",
    [
        "shell.ph\u4e2dp",  # a character an ASCII-only cleaner drops
        "shell.\uff50\uff48\uff50",  # full-width letters
        "shell.p\u0301hp",  # a combining mark
        "shell.php\u00a0",  # a no-break space a trim removes
        "shell.php\u4e2d",
        "shell.p hp",
        "shell.p!hp",
        "shell\u2024php",  # ONE DOT LEADER decomposes to "."
        "shell%2ephp",
        "shell.p%68p",
        "shell.php%20",
        "shell%252ephp",
    ],
)
def test_blocklist_judges_every_form(name: str) -> None:
    assert "extension_blocklist" in failed(name)


@pytest.mark.parametrize(
    "name", [" .htaccess", "\u00a0.htaccess", "%2ehtaccess", ".ht\u4e2daccess"]
)
def test_server_configuration_names_in_every_form(name: str) -> None:
    assert "extension_blocklist" in failed(name)
    assert "extension_allowlist" in failed(name, allowed_extensions=[".htaccess", ".txt"])


@pytest.mark.parametrize(
    "name",
    ["x.php\u4e2d.gif", "x.\uff50\uff48\uff50.gif", "x.php\u00a0.gif", "x%2ephp.gif", "x.p hp.gif"],
)
def test_double_extension_judges_every_form(name: str) -> None:
    assert "double_extension" in failed(name, GIF, allowed_extensions=[".gif"])


@pytest.mark.parametrize("name", ["x.php%2500.gif", "x.php%252500.gif", "x%00.gif"])
def test_null_byte_in_a_decoded_form(name: str) -> None:
    assert "null_byte_injection" in failed(name, GIF, allowed_extensions=[".gif"])


@pytest.mark.parametrize("name", ["shell.\u1d18\u029c\u1d18", "notes.\u0440\u0444"])
def test_blocklist_cannot_judge_an_extension_outside_ascii(name: str) -> None:
    assert "extension_blocklist" in failed(name)


@pytest.mark.parametrize(
    "name",
    [
        "r\u00e9sum\u00e9.gif",
        "\u5199\u771f 2024.gif",
        "report (final) v1.2.gif",
        "100%.gif",
        "report%20final.gif",
        "node.js tips.gif",
        "\u5831\u544a\u66f8.\u6700\u7d42.gif",
    ],
)
def test_ordinary_names_still_pass(name: str) -> None:
    assert failed(name, GIF) == set()
    assert failed(name, GIF, allowed_extensions=[".gif", ".pdf"], check_magic_bytes=False) == set()


def test_sanitised_names_have_no_form_that_fails() -> None:
    assert sanitize_filename("r\u00e9sum\u00e9.final.pdf") == "r\u00e9sum\u00e9.final.pdf"
    for name in ("x.php\u4e2d.gif", "x.\uff50\uff48\uff50.gif", "shell.ph\u4e2dp"):
        out = sanitize_filename(name)
        assert failed(out, GIF, check_magic_bytes=False) == set(), out
        assert "php" not in out


def test_forms_of_a_plain_name_are_the_name() -> None:
    assert stored_forms("report-2024_v1.final.pdf") == ["report-2024_v1.final.pdf"]
    assert stored_forms("a%2eb\u4e2d") == ["a%2eb\u4e2d", "a2eb", "a.b\u4e2d", "a.b"]


@pytest.mark.parametrize("unit", ["%25", "\u4e2d.", "\ufdfa", ".php\u00a0", "%2e"])
def test_time_is_proportional_to_the_name(unit: str) -> None:
    sentinel = UploadSentinel()
    assert_proportional(lambda n: sentinel.validate_bytes(b"x", unit * n + ".txt"), 50_000, 100_000)
