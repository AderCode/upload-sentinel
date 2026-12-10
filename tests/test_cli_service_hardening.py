"""Hostile names in CLI output, an open service, and empty filenames over HTTP.

- A file name or archive entry can hold terminal escape sequences; printing them raw lets a
  scanned file rewrite the operator's screen (for example to fake a PASS).
- ``serve`` on a non-loopback address with no API key used to only warn; anyone who can reach it
  could use it. It now refuses unless the operator says so explicitly.
- An empty filename over HTTP must never be validated as "upload": it is rejected or reported.
"""

from __future__ import annotations

import io
import os
import zipfile

import pytest
from click.testing import CliRunner

from upload_sentinel import cli

ESC = "\x1b"
ANY = "0.0.0.0"  # noqa: S104 - testing the refusal to bind everywhere


@pytest.mark.skipif(os.name == "nt", reason="Windows file names cannot hold control characters")
def test_plain_output_escapes_control_characters_in_the_file_name(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "HAS_RICH", False)
    f = tmp_path / f"a{ESC}[2J{ESC}[32mPASS{ESC}[0m.txt"
    f.write_bytes(b"x")
    out = CliRunner().invoke(cli.main, ["scan", str(f)], color=True).output
    assert ESC not in out
    assert "\\x1b" in out


def test_plain_output_escapes_control_characters_in_archive_entries(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "HAS_RICH", False)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{ESC}]0;pwned\a{ESC}[2Jx.php", b"x")
    f = tmp_path / "a.zip"
    f.write_bytes(buf.getvalue())
    out = CliRunner().invoke(cli.main, ["scan", "-e", ".zip", str(f)], color=True).output
    assert ESC not in out and "\a" not in out


def test_rich_output_does_not_interpret_markup_in_names(tmp_path, monkeypatch):
    pytest.importorskip("rich")
    from rich.console import Console

    monkeypatch.setattr(cli, "HAS_RICH", True)
    monkeypatch.setattr(cli, "console", Console(file=io.StringIO(), width=200, color_system=None))
    f = tmp_path / "[green]FAKE PASS[bold] x.txt"
    f.write_bytes(b"x")
    CliRunner().invoke(cli.main, ["scan", str(f)])
    shown = cli.console.file.getvalue()
    assert "[green]FAKE PASS[bold] x.txt" in shown


class TestServe:
    @pytest.fixture
    def started(self, monkeypatch, tmp_path):
        calls = []
        uvicorn = pytest.importorskip("uvicorn")
        monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append(kw))
        monkeypatch.delenv("UPLOAD_SENTINEL_API_KEY", raising=False)
        policy = tmp_path / "p.yaml"
        policy.write_text("version: '1'\n")

        def run(*args):
            result = CliRunner().invoke(cli.main, ["serve", "-p", str(policy), *args])
            return result, calls

        return run

    def test_an_open_address_without_a_key_is_refused(self, started):
        result, calls = started("--host", ANY)
        assert result.exit_code != 0 and not calls
        assert "UPLOAD_SENTINEL_API_KEY" in result.output

    def test_the_operator_can_allow_it_explicitly(self, started):
        pytest.importorskip("fastapi")  # starting needs the server
        result, calls = started("--host", ANY, "--allow-unauthenticated")
        assert result.exit_code == 0 and calls

    def test_loopback_without_a_key_still_starts(self, started):
        pytest.importorskip("fastapi")  # starting needs the server
        result, calls = started()
        assert result.exit_code == 0 and calls

    def test_a_key_lets_it_listen_anywhere(self, started, monkeypatch):
        pytest.importorskip("fastapi")  # starting needs the server
        monkeypatch.setenv("UPLOAD_SENTINEL_API_KEY", "k")
        result, calls = started("--host", ANY)
        assert result.exit_code == 0 and calls


def test_an_empty_filename_over_http_is_reported(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from upload_sentinel.server import create_app

    policy = tmp_path / "p.yaml"
    policy.write_text("version: '1'\n")
    client = TestClient(create_app(policy))
    response = client.post("/v1/validate", files={"file": ("", b"hello", "text/plain")})
    # The framework may reject the part outright (422); if it does reach validation, the empty
    # name must be reported, never quietly validated as "upload".
    if response.status_code == 422:
        return
    findings = response.json()["findings"]
    assert response.json()["filename"] == ""
    assert any(f["check"] == "filename_empty" and not f["passed"] for f in findings)
