"""Bad CLI sizes and hostile policy files end in a clean error, never a traceback or raw escapes."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from tests.timing import assert_proportional
from upload_sentinel.cli import main
from upload_sentinel.policy import Policy

# A policy key that clears the screen and prints a fake verdict when written to a terminal.
ESC_KEY = "\x1b[2J\x1b[31mFAKE OK\x1b[0m"


@pytest.mark.parametrize("size", ["abc", "10XB", "-1", "0", "0.5"])
def test_scan_refuses_a_bad_size_as_a_usage_error(tmp_path, size):
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    result = CliRunner().invoke(main, ["scan", "--json", "-s", size, str(f)])
    assert result.exit_code == 2, result.output
    assert "--max-size" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


def _deep(depth: int) -> str:
    return "rules: " + "[" * depth + "]" * depth + "\n"


def test_deeply_nested_policy_file_is_a_clean_cli_error(tmp_path):
    p = tmp_path / "deep.yaml"
    p.write_text(_deep(3000))
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    for args in (["scan", "-p", str(p), str(f)], ["audit", "-p", str(p)]):
        result = CliRunner().invoke(main, args)
        assert result.exit_code == 1, result.output
        assert "Traceback" not in result.output
        assert isinstance(result.exception, SystemExit)


def _load_deep(depth: int) -> None:
    with pytest.raises(ValueError, match="Invalid policy: the document is nested too deeply"):
        Policy.from_yaml(_deep(depth))


def test_deeply_nested_yaml_is_a_policy_error_and_quick():
    # The loader gives up at a fixed depth, so eight times the nesting costs about the same
    # (about 0.7 s either way, mostly reaching that depth); one whose work grew with the square
    # of the nesting would take far more than three times as long. Measured against itself,
    # fastest of several runs, rather than against a fixed number of seconds that a slow CI
    # runner can miss (one took 2.04 s for 40,000 levels against a 2.0 s limit).
    assert_proportional(_load_deep, 5_000, 40_000, factor=3.0)


def test_unknown_key_message_escapes_control_characters():
    with pytest.raises(ValueError) as exc:
        Policy.from_yaml(f'rules:\n  "{ESC_KEY}": 1\n'.replace("\x1b", "\\e"))
    assert "\x1b" not in str(exc.value)
    assert "\\x1b[2J" in str(exc.value)


def test_cli_prints_policy_errors_escaped(tmp_path):
    p = tmp_path / "esc.yaml"
    p.write_text(f'rules:\n  "{ESC_KEY}": 1\n'.replace("\x1b", "\\e"))
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    for args in (["scan", "-p", str(p), str(f)], ["audit", "-p", str(p)]):
        result = CliRunner().invoke(main, args, color=True)
        assert result.exit_code == 1, result.output
        assert "\x1b" not in result.output
        assert "Traceback" not in result.output


@pytest.mark.parametrize("args", [["scan", "-p", "P", "F"], ["audit", "-p", "P"]])
def test_cli_escapes_any_policy_error_message(tmp_path, monkeypatch, args):
    # Messages can quote policy values (paths, URLs, engine errors): the CLI escapes them all.
    def boom(*_a, **_k):
        raise ValueError(f"Invalid policy: {ESC_KEY}")

    monkeypatch.setattr(Policy, "load", boom)
    p = tmp_path / "p.yaml"
    p.write_text("{}\n")
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    args = [str(p) if a == "P" else str(f) if a == "F" else a for a in args]
    result = CliRunner().invoke(main, args, color=True)
    assert result.exit_code == 1, result.output
    assert "\x1b" not in result.output
    assert "\\x1b[2J" in result.output


@pytest.mark.parametrize("size", ["0", "0.5", "-1", "10XB"])
def test_init_refuses_a_size_scan_would_refuse(tmp_path, size):
    out = tmp_path / "p.yaml"
    result = CliRunner().invoke(main, ["init", "-o", str(out), "-e", ".pdf", "-s", size])
    assert result.exit_code == 2, result.output
    assert not out.exists()
