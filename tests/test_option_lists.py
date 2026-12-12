"""An allowlist that is given must say something: an empty, null or unmatchable list is an
error, never "no allowlist" (only leaving the option out turns it off)."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from upload_sentinel import UploadSentinel
from upload_sentinel.cli import main
from upload_sentinel.policy import Policy


@pytest.mark.parametrize(
    "yaml_text",
    [
        "rules:\n  extensions:\n    allowed:\n",
        "rules:\n  extensions:\n    blocked: ~\n",
        "rules:\n  content_types:\n    allowed:\n",
        "rules:\n  extensions:\n    allowed: ['*.foo']\n",
        "rules:\n  extensions:\n    mode: blocklist\n    blocked: [tar.gz]\n",
        "rules:\n  extensions:\n    mode: blocklist\n    blocked: ['.foo ']\n",
    ],
)
def test_policy_refuses_a_list_that_says_nothing(yaml_text):
    with pytest.raises(ValueError, match="rules.(extensions|content_types)"):
        Policy.from_yaml(yaml_text)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"allowed_extensions": []},
        {"allowed_extensions": ()},
        {"blocked_extensions": []},
        {"allowed_content_types": []},
        {"allowed_extensions": ["*.pdf"]},
        {"blocked_extensions": ["tar.gz"]},
        {"blocked_extensions": [".foo "]},
        {"allowed_content_types": ["text/plain", ""]},
    ],
)
def test_constructor_refuses_an_empty_or_unmatchable_list(kwargs):
    with pytest.raises(ValueError):
        UploadSentinel(**kwargs)


@pytest.mark.parametrize("option", ["allowed_extensions", "blocked_extensions",
                                    "allowed_content_types"])  # fmt: skip
def test_constructor_refuses_a_bare_string(option):
    with pytest.raises(TypeError, match=option):
        UploadSentinel(**{option: ".foo"})


def test_constructor_keeps_the_empty_extension():
    # "" names a file with no extension, which a policy cannot express but the API can.
    allowed = UploadSentinel(allowed_extensions=[".txt", ""], check_content=False)
    assert allowed.validate_bytes(b"hello", "README").passed


def test_constructor_adds_the_dot_like_a_policy():
    blocked = UploadSentinel(blocked_extensions=["foo"], check_content=False)
    assert not blocked.validate_bytes(b"hello", "a.foo").passed
    allowed = UploadSentinel(allowed_extensions=["txt"], check_content=False)
    assert allowed.validate_bytes(b"hello", "a.txt").passed
    assert not allowed.validate_bytes(b"hello", "a.html").passed


@pytest.mark.parametrize("command", ["scan", "init"])
@pytest.mark.parametrize("value", ["", " ", ".pdf,", "*.pdf", "tar.gz"])
def test_cli_refuses_an_empty_or_unmatchable_extension(tmp_path, command, value):
    f = tmp_path / "notes.html"
    f.write_text("<p>hello</p>")
    args = ["scan", "--json", "-e", value, str(f)]
    if command == "init":
        args = ["init", "-o", str(tmp_path / "p.yaml"), "-e", value, "-s", "1MB"]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 2, result.output
    assert "--extensions" in result.output
    assert "Traceback" not in result.output
    assert not (tmp_path / "p.yaml").exists()
