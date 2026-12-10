"""Tests for bringing your own scanner: any object that meets the public ``Scanner`` protocol.

The rule they enforce: a scanner the integrator writes is held to the same fail-closed contract
as the built-in engines. Only an empty list passes; a detection, an exception or a result of the
wrong shape fails the upload. They also run the README's example, so the documented way to plug
in a scanner keeps working.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from upload_sentinel import UploadSentinel

if TYPE_CHECKING:
    from upload_sentinel.scanners import Scanner

README = Path(__file__).resolve().parents[2] / "README.md"
EXAMPLE_MARKER = "<!-- example: custom-scanner -->"


def readme_example() -> str:
    """The Python block that follows the custom-scanner marker in the README."""
    text = README.read_text(encoding="utf-8")
    _, found, after = text.partition(EXAMPLE_MARKER)
    assert found, "README lost its custom-scanner example"
    match = re.search(r"```python\n(.*?)```", after, re.DOTALL)
    assert match, "no python block after the custom-scanner marker"
    return match.group(1)


def sentinel_with(scanner: Scanner) -> UploadSentinel:
    return UploadSentinel(allowed_extensions=[".txt"], scan_malware=scanner)


def malware_findings(result):
    return [f for f in result.findings if f.check.startswith("malware")]


class Fixed:
    """A vendor stand-in that always answers the same thing."""

    def __init__(self, answer):
        self.answer = answer

    def scan(self, data: bytes):
        return self.answer


class Raises:
    def scan(self, data: bytes):
        raise TimeoutError("vendor API did not answer")


class TestTheProtocolIsPublic:
    def test_scanner_is_exported_next_to_the_built_in_engines(self):
        from upload_sentinel import scanners

        assert "Scanner" in scanners.__all__


class TestCustomScannersFailClosed:
    def test_a_clean_answer_passes(self):
        result = sentinel_with(Fixed([])).validate_bytes(b"hello", "a.txt")
        assert result.passed
        assert [f.check for f in malware_findings(result)] == ["malware_scan"]

    def test_a_detection_fails(self):
        result = sentinel_with(Fixed(["Vendor.Trojan.X"])).validate_bytes(b"hello", "a.txt")
        assert not result.passed
        assert [f.check for f in malware_findings(result)] == ["malware_detected"]

    def test_an_exception_fails(self):
        result = sentinel_with(Raises()).validate_bytes(b"hello", "a.txt")
        assert not result.passed
        assert [f.check for f in malware_findings(result)] == ["malware_scan_failed"]

    @pytest.mark.parametrize(
        "answer",
        [None, False, "CLEAN", "", (), {}, {"infected": False}, [None], ["ok", 1]],
        ids=repr,
    )
    def test_a_vendor_style_verdict_is_not_read_as_clean(self, answer):
        # Wrappers often pass the vendor's own verdict straight through; none of these may pass.
        result = sentinel_with(Fixed(answer)).validate_bytes(b"hello", "a.txt")
        assert not result.passed
        assert [f.check for f in malware_findings(result)] == ["malware_scan_failed"]


class TestReadmeExample:
    def namespace(self):
        ns: dict = {}
        exec(compile(readme_example(), "README.md", "exec"), ns)  # noqa: S102 - our own docs
        return ns

    def test_it_blocks_the_listed_file(self):
        ns = self.namespace()
        result = ns["sentinel"].validate_bytes(ns["KNOWN_BAD"], "report.pdf")
        assert not result.passed
        assert [f.check for f in malware_findings(result)] == ["malware_detected"]

    def test_it_passes_other_files(self):
        ns = self.namespace()
        scanner = ns["HashBlocklistScanner"](["0" * 64])
        assert scanner.scan(b"%PDF-1.7 something else") == []
