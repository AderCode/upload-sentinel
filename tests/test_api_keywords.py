"""Constructor options are keyword-only and named for what they do."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.scanners import ClamdScanner, IcapScanner


def test_options_are_keyword_only():
    # A positional call would silently bind to whatever option sits at that index.
    with pytest.raises(TypeError):
        UploadSentinel([".txt"])  # type: ignore[misc]


@pytest.mark.parametrize("old", ["sanitize_filename", "scan_malware"])
def test_old_names_are_gone(old):
    with pytest.raises(TypeError, match=old):
        UploadSentinel(**{old: None})


def test_check_filename_toggles_the_filename_check():
    on = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"x", "CON.txt")
    off = UploadSentinel(allowed_extensions=[".txt"], check_filename=False).validate_bytes(
        b"x", "CON.txt"
    )
    assert not on.passed
    assert off.passed


def test_scanner_runs_the_given_engine():
    class Found:
        def scan(self, data: bytes) -> list[str]:
            return ["Test.Sig"]

    result = UploadSentinel(allowed_extensions=[".txt"], scanner=Found()).validate_bytes(
        b"x", "a.txt"
    )
    assert any(f.check == "malware_detected" and not f.passed for f in result.findings)


@pytest.mark.parametrize(
    "build", [lambda: ClamdScanner("127.0.0.1:3310", 5.0), lambda: IcapScanner("icap://h/s", 5.0)]
)
def test_scanner_timeouts_are_keyword_only(build):
    with pytest.raises(TypeError):
        build()
