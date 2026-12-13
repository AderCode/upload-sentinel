"""Tests for the CLI."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from upload_sentinel.cli import main
from upload_sentinel.policy import Policy


def _scan(path, *args):
    result = CliRunner().invoke(main, ["scan", "--json", "-e", ".svg", *args, str(path)])
    return result, json.loads(result.output)[0]


def _evil_svg(tmp_path):
    p = tmp_path / "evil.svg"
    p.write_bytes(b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
    return p


def test_content_checks_run_by_default(tmp_path):
    result, report = _scan(_evil_svg(tmp_path))
    assert result.exit_code == 1
    assert any(f["check"] == "svg_script" and not f["passed"] for f in report["findings"])


def test_no_content_flag_skips_content_checks(tmp_path):
    _, report = _scan(_evil_svg(tmp_path), "--no-content")
    assert not any(f["check"] == "svg_script" for f in report["findings"])


def test_init_enables_content_checks(tmp_path):
    out = tmp_path / "policy.yaml"
    result = CliRunner().invoke(main, ["init", "-o", str(out), "-e", ".pdf", "-s", "5MB"])
    assert result.exit_code == 0
    assert "check: true" in out.read_text()


def test_json_output_exit_code_reflects_failure(tmp_path):
    ok = tmp_path / "ok.pdf"
    ok.write_bytes(b"%PDF-1.4\n%%EOF\n")
    result = CliRunner().invoke(main, ["scan", "--json", "-e", ".pdf", str(ok)])
    assert result.exit_code == 0


def test_max_size_default_is_documented_in_help():
    result = CliRunner().invoke(main, ["scan", "--help"])
    assert "default: 10MB" in result.output


def test_content_type_help_says_it_needs_an_allowlist(tmp_path):
    result = CliRunner().invoke(main, ["scan", "--help"], terminal_width=200)
    assert "content_types.allowed" in " ".join(result.output.split())
    # As the help says: with no content-type allowlist the type is not checked at all.
    f = tmp_path / "a.txt"
    f.write_text("hello")
    out = CliRunner().invoke(main, ["scan", "--json", "--content-type", "x/evil", str(f)])
    assert not [c for c in json.loads(out.output)[0]["findings"] if "content_type" in c["check"]]


def test_readme_claim_about_yaml_numbers_holds():
    # README, Policy File: 010 and 1_000 are refused rather than read as 8 and 1000 (YAML 1.1).
    for number in ("010", "1_000"):
        with pytest.raises(ValueError, match="plain decimal"):
            Policy.from_yaml(f"rules:\n  file_size:\n    max: {number}\n")
    assert Policy.from_yaml("rules:\n  file_size:\n    max: '010'\n").max_file_size == "010"


def test_serve_requires_policy():
    result = CliRunner().invoke(main, ["serve"])
    assert result.exit_code != 0
    assert "policy" in result.output.lower()


def test_json_output_matches_to_dict(tmp_path):
    ok = tmp_path / "ok.pdf"
    ok.write_bytes(b"%PDF-1.4\n%%EOF\n")
    result = CliRunner().invoke(main, ["scan", "--json", "-e", ".pdf", str(ok)])
    assert set(json.loads(result.output)[0]) == {
        "filename",
        "file_size",
        "passed",
        "findings",
    }


@pytest.mark.parametrize("module", ["upload_sentinel", "upload_sentinel.cli"])
def test_python_dash_m_runs_cli(module):
    import subprocess
    import sys

    out = subprocess.run(  # noqa: S603
        [sys.executable, "-m", module, "--help"], capture_output=True, text=True, check=False
    )
    assert out.returncode == 0
    assert "scan" in out.stdout
