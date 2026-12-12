"""CLI handling of conflicting options, unreadable inputs and hostile names."""

from __future__ import annotations

import json
import os
import sys
import threading

import pytest
from click.testing import CliRunner

from upload_sentinel import UploadInput
from upload_sentinel.cli import main


def _policy(tmp_path):
    p = tmp_path / "policy.yaml"
    assert (
        CliRunner().invoke(main, ["init", "-o", str(p), "-e", ".svg", "-s", "1MB"]).exit_code == 0
    )
    return p


@pytest.mark.parametrize("extra", [["-e", ".exe"], ["-s", "1GB"], ["--no-content"]])
def test_policy_refuses_options_it_would_ignore(tmp_path, extra):
    f = tmp_path / "a.svg"
    f.write_bytes(b"<svg/>")
    result = CliRunner().invoke(main, ["scan", "-p", str(_policy(tmp_path)), *extra, str(f)])
    assert result.exit_code == 2
    assert "cannot be combined with --policy" in result.output


def test_init_refuses_unparseable_size(tmp_path):
    out = tmp_path / "p.yaml"
    result = CliRunner().invoke(main, ["init", "-o", str(out), "-e", ".pdf", "-s", "ten"])
    assert result.exit_code == 2
    assert not out.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="control characters in a file name")
def test_unreadable_input_is_in_json_and_escaped(tmp_path):
    name = str(tmp_path / "x\x1b]0;pwned\x07.svg")
    os.mkdir(name)
    result = CliRunner().invoke(main, ["scan", "--json", "-e", ".svg", name])
    assert result.exit_code == 1
    assert "\x1b" not in result.stderr
    report = json.loads(result.stdout)
    assert report == [{"filename": name, "passed": False, "error": report[0]["error"]}]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "pipe.svg"
    os.mkfifo(fifo)
    outcome: list[BaseException] = []

    def scan():
        try:
            UploadInput.from_path(fifo)
        except BaseException as e:  # noqa: BLE001
            outcome.append(e)

    t = threading.Thread(target=scan, daemon=True)
    t.start()
    t.join(5)
    if t.is_alive():  # unblock the reader so the test process can exit
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        pytest.fail("reading a FIFO blocked")
    assert outcome and isinstance(outcome[0], ValueError)


@pytest.mark.skipif(sys.platform == "win32", reason="no /dev/zero")
def test_device_is_refused():
    with pytest.raises(ValueError, match="Not a regular file"):
        UploadInput.from_path("/dev/zero")
