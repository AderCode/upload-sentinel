"""Policy files fail cleanly: a key repeated in any mapping is an error rather than "last one
wins", a YAML syntax error is a ValueError (a clean CLI message, not a traceback), and a size of
any length is parsed exactly instead of overflowing."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from upload_sentinel import Policy
from upload_sentinel.cli import main
from upload_sentinel.validators.file_size import parse_size


@pytest.mark.parametrize(
    "text",
    [
        "version: '1'\nversion: '1'\n",
        "rules:\n  content:\n    check: true\n  content:\n    check: false\n",
        "rules:\n  filename:\n    check: true\n    check: false\n",
        "rules:\n  extensions:\n    allowed: [.pdf]\n    allowed: [.exe]\n",
    ],
)
def test_a_repeated_key_is_an_error(text):
    with pytest.raises(ValueError, match="duplicate key"):
        Policy.from_yaml(text)


def test_the_cli_reports_yaml_errors_without_a_traceback(tmp_path):
    for i, text in enumerate(["rules: [\n", "rules:\n  content:\n    check: 1\n    check: 2\n"]):
        policy = tmp_path / f"p{i}.yaml"
        policy.write_text(text)
        target = tmp_path / "a.txt"
        target.write_bytes(b"x")
        result = CliRunner().invoke(main, ["scan", "-p", str(policy), str(target)])
        assert result.exit_code != 0 and "Traceback" not in result.output, result.output
        assert "Invalid policy" in result.output


def test_a_size_with_hundreds_of_digits_is_parsed_exactly():
    assert parse_size("9" * 400 + "GB") == int("9" * 400) * 1024**3
    assert parse_size("1.5KB") == 1536
    assert parse_size("0.1KB") == 102
