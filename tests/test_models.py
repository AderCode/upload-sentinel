"""Tests for UploadInput.from_path: the size it records must never understate the file."""

from __future__ import annotations

import os
import stat
from types import SimpleNamespace

from upload_sentinel.models import UploadInput


def test_a_file_larger_than_the_limit_is_truncated(tmp_path):
    p = tmp_path / "big.bin"
    p.write_bytes(b"x" * 100)
    upload = UploadInput.from_path(p, max_bytes=10)
    assert upload.truncated and upload.size >= 100 and len(upload.data) == 10


def test_a_file_that_fits_is_not_truncated(tmp_path):
    p = tmp_path / "ok.bin"
    p.write_bytes(b"x" * 10)
    upload = UploadInput.from_path(p, max_bytes=10)
    assert not upload.truncated and upload.size == 10


def test_a_stale_size_cannot_hide_that_the_file_was_cut_off(tmp_path, monkeypatch):
    # The file grew after its size was measured: the recorded size says 5 bytes but the file
    # holds 100. Reading stops at max_bytes, so without a check the input would look complete.
    p = tmp_path / "grew.bin"
    p.write_bytes(b"x" * 100)
    real_fstat = os.fstat
    stale = SimpleNamespace(st_size=5, st_mode=stat.S_IFREG)

    def fake_fstat(fd):
        real_fstat(fd)  # still validates the descriptor
        return stale

    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(type(p), "stat", lambda self, **kw: stale)
    upload = UploadInput.from_path(p, max_bytes=10)
    assert upload.truncated


def test_a_file_that_grew_but_still_fits_reports_its_real_size(tmp_path, monkeypatch):
    p = tmp_path / "grew_small.bin"
    p.write_bytes(b"x" * 8)
    real_fstat = os.fstat
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: (real_fstat(fd), SimpleNamespace(st_size=3, st_mode=stat.S_IFREG))[1],
    )
    monkeypatch.setattr(
        type(p), "stat", lambda self, **kw: SimpleNamespace(st_size=3, st_mode=stat.S_IFREG)
    )
    upload = UploadInput.from_path(p, max_bytes=10)
    assert upload.size == 8 and len(upload.data) == 8 and not upload.truncated


def test_version_comes_from_the_package_metadata():
    import re
    from importlib.metadata import PackageNotFoundError, version
    from pathlib import Path

    import pytest

    import upload_sentinel

    pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text("utf-8")
    declared = re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1)
    try:
        installed = version("upload-sentinel")
    except PackageNotFoundError:
        pytest.skip("the package is not installed")
    assert upload_sentinel.__version__ == installed == declared
