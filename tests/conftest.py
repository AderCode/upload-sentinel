"""Shared test fixtures for Upload Sentinel tests."""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    """Path to the test fixtures directory."""
    return FIXTURES_DIR


@pytest.fixture
def tmp_file(tmp_path: Path):
    """Factory fixture for creating temporary test files."""

    def _create(name: str, content: bytes = b"test content") -> Path:
        path = tmp_path / name
        path.write_bytes(content)
        return path

    return _create


@pytest.fixture
def png_file(tmp_path: Path) -> Path:
    """Create a minimal valid PNG file."""
    # Minimal 1x1 PNG
    png_data = (
        b"\x89PNG\r\n\x1a\n"  # PNG signature
        b"\x00\x00\x00\rIHDR"  # IHDR chunk
        b"\x00\x00\x00\x01"  # Width: 1
        b"\x00\x00\x00\x01"  # Height: 1
        b"\x08\x02"  # 8-bit RGB
        b"\x00\x00\x00"  # Compression, filter, interlace
        b"\x90wS\xde"  # CRC
        b"\x00\x00\x00\x0cIDATx"  # IDAT chunk
        b"\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05"
        b"\x18\xd8N"  # CRC
        b"\x00\x00\x00\x00IEND"  # IEND chunk
        b"\xaeB`\x82"  # CRC
    )
    path = tmp_path / "test.png"
    path.write_bytes(png_data)
    return path


@pytest.fixture
def jpeg_file(tmp_path: Path) -> Path:
    """Create a minimal valid JPEG file."""
    # Minimal JPEG with SOI and EOI markers
    jpeg_data = b"\xff\xd8\xff\xe0" + b"\x00" * 100 + b"\xff\xd9"
    path = tmp_path / "test.jpg"
    path.write_bytes(jpeg_data)
    return path


@pytest.fixture
def pdf_file(tmp_path: Path) -> Path:
    """Create a minimal valid PDF file."""
    pdf_data = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    path = tmp_path / "test.pdf"
    path.write_bytes(pdf_data)
    return path


@pytest.fixture
def fake_png(tmp_path: Path) -> Path:
    """Create a file with .png extension but PHP content (extension spoofing)."""
    path = tmp_path / "malicious.png"
    path.write_bytes(b"<?php echo 'pwned'; ?>")
    return path


@pytest.fixture
def policy_file(tmp_path: Path) -> Path:
    """Create a test policy YAML file."""
    policy_yaml = """
version: "1"
rules:
  extensions:
    mode: allowlist
    allowed: [".pdf", ".png", ".jpg", ".jpeg"]
  file_size:
    max: "5MB"
  filename:
    sanitize: true
    max_length: 100
  magic_bytes:
    enabled: true
  content:
    check: false
"""
    path = tmp_path / "policy.yaml"
    path.write_text(policy_yaml)
    return path
