"""The package's bundled data must be an exact copy of spec/data (the source of truth)."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec" / "data"
PKG = ROOT / "src" / "upload_sentinel" / "_data"


@pytest.mark.skipif(not SPEC.is_dir(), reason="spec/ not available outside the repository")
def test_bundled_data_matches_spec():
    spec_files = {p.name: p.read_bytes() for p in SPEC.glob("*.json")}
    pkg_files = {p.name: p.read_bytes() for p in PKG.glob("*.json")}
    assert spec_files == pkg_files, "run: python scripts/sync_spec_data.py"
