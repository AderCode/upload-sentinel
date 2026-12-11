"""The command scanner closes the pipes it opens, on every path.

The HTTP service runs one scan per upload for as long as it is up, so a pipe left for the
garbage collector on each scan is a file-descriptor leak under load. A leaked pipe shows up as
a ResourceWarning when its object is collected; these tests make that warning fail.
"""

from __future__ import annotations

import gc
import os
import sys
import warnings

import pytest

from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners.command import CommandScanner

PY = sys.executable


def _resource_warnings(scan) -> list[str]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        scan()
        gc.collect()
    return [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)]


def test_a_clean_scan_closes_its_pipes():
    scanner = CommandScanner([PY, "-c", "import sys; sys.stdin.read()"])
    assert _resource_warnings(lambda: scanner.scan(b"x" * 1000)) == []


def test_a_failed_scan_closes_its_pipes():
    scanner = CommandScanner([PY, "-c", "import sys; sys.exit(3)"])

    def scan() -> None:
        with pytest.raises(ScanError):
            scanner.scan(b"x")

    assert _resource_warnings(scan) == []


def test_a_scanner_that_stops_reading_early_closes_its_pipes():
    # It exits without reading, so writing the upload fails with a broken pipe.
    scanner = CommandScanner([PY, "-c", "import sys; sys.exit(0)"])
    assert _resource_warnings(lambda: scanner.scan(b"x" * (4 << 20))) == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_a_timed_out_scan_closes_its_pipes():
    scanner = CommandScanner([PY, "-c", "import time; time.sleep(30)"], timeout=0.5)

    def scan() -> None:
        with pytest.raises(ScanError):
            scanner.scan(b"x")

    assert _resource_warnings(scan) == []
