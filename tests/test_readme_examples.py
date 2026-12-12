"""Every Python example in the README runs as written.

Each block runs on its own in a fresh folder that holds the files the examples name: a policy
(``upload-sentinel.yaml``), a PDF (``uploaded_file.pdf``) and a JPEG (``photo.jpg``). A block
that imports an optional package not installed here is skipped; CI installs them all.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
BLOCKS = [
    (README.count("\n", 0, m.start()) + 1, m.group(1))
    for m in re.finditer(r"```python\n(.*?)```", README, re.S)
]


def test_the_readme_has_python_examples():
    assert len(BLOCKS) >= 6


@pytest.mark.parametrize(("line", "code"), BLOCKS, ids=[f"line-{n}" for n, _ in BLOCKS])
def test_example_runs(line, code, tmp_path):
    shutil.copy(ROOT / "examples" / "policy.yaml", tmp_path / "upload-sentinel.yaml")
    (tmp_path / "uploaded_file.pdf").write_bytes(b"%PDF-1.7\n%%EOF\n")
    try:
        from PIL import Image

        Image.new("RGB", (4, 4), "white").save(tmp_path / "photo.jpg", "JPEG")
    except ImportError:
        pass
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    run = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    missing = re.search(r"No module named '(flask|PIL)'", run.stderr)
    if missing and not os.environ.get("CI"):
        pytest.skip(f"{missing.group(1)} is not installed here")
    assert run.returncode == 0, f"README line {line}:\n{run.stderr}"
