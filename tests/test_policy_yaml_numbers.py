"""Numbers in a policy must be plain decimals.

YAML 1.1 reads an unquoted ``010`` as 8, ``0x10`` as 16, ``0b10`` as 2, ``1:00:00`` as 3600 and
``1_000`` as 1000, so a limit can silently mean something other than what it shows. Such a
number is an invalid policy, with a message that says how to write it instead.
"""

from __future__ import annotations

import contextlib

import pytest
from click.testing import CliRunner

from upload_sentinel import Policy
from upload_sentinel.cli import main
from upload_sentinel.policy import _load_yaml

from .timing import assert_proportional

FIELDS = [
    "rules:\n  file_size:\n    max: {}\n",
    "rules:\n  filename:\n    max_length: {}\n",
    "rules:\n  content:\n    max_image_pixels: {}\n",
    "rules:\n  content:\n    max_unpacked_size: {}\n",
    "rules:\n  content:\n    max_compression_ratio: {}\n",
    "rules:\n  content:\n    max_archive_entries: {}\n",
    "rules:\n  content:\n    max_archive_depth: {}\n",
    "rules:\n  malware:\n    engine: clamd\n    timeout: {}\n",
]
NOT_DECIMAL = ["010", "0400", "-010", "0x10", "0b11", "1:00:00", "1_0", "+1_000", "1_0.5", "1:30.5"]


@pytest.mark.parametrize("number", NOT_DECIMAL)
@pytest.mark.parametrize("field", FIELDS)
def test_a_number_that_is_not_a_plain_decimal_is_refused(field, number):
    with pytest.raises(ValueError, match="plain decimal"):
        Policy.from_yaml(field.format(number))


@pytest.mark.parametrize("number", ["010", "0x10", "1:00:00", "1_000"])
def test_the_rule_holds_anywhere_in_the_document(number):
    # Exit codes and plugin options are numbers too; none may be read in another base.
    with pytest.raises(ValueError, match="plain decimal"):
        _load_yaml(f"a:\n  b: [0, {number}]\n", "Invalid policy")


def test_the_message_says_what_yaml_read_and_how_to_write_it():
    with pytest.raises(ValueError) as info:
        Policy.from_yaml("rules:\n  file_size:\n    max: 010\n")
    message = str(info.value)
    assert "010" in message and "8" in message
    assert '"10MB"' in message
    assert "line 3" in message


@pytest.mark.parametrize(
    ("text", "attr", "value"),
    [
        ("rules:\n  file_size:\n    max: 10\n", "max_file_size", 10),
        ("rules:\n  file_size:\n    max: '010'\n", "max_file_size", "010"),
        ('rules:\n  file_size:\n    max: "10MB"\n', "max_file_size", "10MB"),
        ("rules:\n  filename:\n    max_length: 200\n", "max_filename_length", 200),
        ("rules:\n  content:\n    max_archive_depth: 0\n", None, None),
        ("rules:\n  malware:\n    engine: clamd\n    timeout: 2.5\n", "malware_timeout", 2.5),
        ("rules:\n  malware:\n    engine: clamd\n    timeout: .5\n", "malware_timeout", 0.5),
        ("rules:\n  malware:\n    engine: clamd\n    timeout: 1.0e+1\n", "malware_timeout", 10.0),
    ],
)
def test_plain_decimals_and_quoted_sizes_still_load(text, attr, value):
    if attr is None:  # 0 is a plain decimal; the range check, not this rule, refuses it
        with pytest.raises(ValueError) as info:
            Policy.from_yaml(text)
        assert "plain decimal" not in str(info.value)
        return
    assert getattr(Policy.from_yaml(text), attr) == value


def test_a_policy_written_by_to_yaml_loads_again():
    policy = Policy.from_yaml("rules:\n  file_size:\n    max: 2048\n")
    assert Policy.from_yaml(policy.to_yaml()).max_file_size == 2048


def test_the_cli_reports_it_cleanly(tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text("rules:\n  file_size:\n    max: 0x10\n")
    target = tmp_path / "a.txt"
    target.write_bytes(b"x")
    result = CliRunner().invoke(main, ["scan", "-p", str(policy), str(target)])
    assert result.exit_code != 0 and "Traceback" not in result.output, result.output
    assert "plain decimal" in result.output


def test_checking_a_long_number_takes_time_in_proportion():
    def load(n: int) -> None:
        for digits in ("1" * n, "1_" * (n // 2), "1:" * (n // 2) + "1"):
            with contextlib.suppress(ValueError):
                _load_yaml(f"a: {digits}\n", "x")

    assert_proportional(load, 100_000, 200_000)
