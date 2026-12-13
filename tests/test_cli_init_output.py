"""`upload-sentinel init` never overwrites a file unless asked, and never writes a policy that
`scan -p` would refuse."""

from __future__ import annotations

import os
import sys

import pytest
from click.testing import CliRunner

from upload_sentinel.cli import main
from upload_sentinel.policy import Policy


def _init(out, *extra):
    return CliRunner().invoke(main, ["init", "-o", str(out), "-e", ".pdf", "-s", "1MB", *extra])


def test_init_refuses_to_overwrite_an_existing_file(tmp_path):
    out = tmp_path / "upload-sentinel.yaml"
    out.write_text("precious\n")
    result = _init(out)
    assert result.exit_code == 2, result.output
    assert "--force" in result.output
    assert out.read_text() == "precious\n"


def test_init_force_overwrites(tmp_path):
    out = tmp_path / "upload-sentinel.yaml"
    out.write_text("old\n")
    result = _init(out, "--force")
    assert result.exit_code == 0, result.output
    assert Policy.load(out).allowed_extensions == [".pdf"]


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
def test_init_does_not_write_through_a_link(tmp_path):
    target = tmp_path / "elsewhere.txt"
    link = tmp_path / "upload-sentinel.yaml"
    os.symlink(target, link)  # dangling: the target does not exist yet
    result = _init(link)
    assert result.exit_code == 2, result.output
    assert not target.exists()


@pytest.mark.parametrize("size", ["0", "0.5"])
def test_init_never_writes_a_policy_scan_refuses(tmp_path, size):
    out = tmp_path / "p.yaml"
    result = CliRunner().invoke(main, ["init", "-o", str(out), "-e", ".pdf", "-s", size])
    assert result.exit_code != 0, result.output
    assert not out.exists()
