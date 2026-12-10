"""Tests for the command scanner, using small Python scripts as stand-in scanners.

The rules they enforce: the verdict comes from the exit code alone, and only a configured clean
code with no signature in the output is clean. Any other code, a signal, a timeout or a program
that cannot start raises, so the validator above it fails closed. By default the bytes go to
stdin and nothing touches the disk; ``input="file"`` is the opt-in exception, and its private
temporary file is gone after every scan, whatever happened.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import time

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners.command import CommandScanner

PY = sys.executable
FOUND = r": (.+) FOUND$"


def script(code: str, *args: str, **kw) -> CommandScanner:
    return CommandScanner([PY, "-c", code, *args], **kw)


def exits(code: int, out: str = "") -> CommandScanner:
    return script(
        f"import sys; sys.stdout.write({out!r}); sys.exit({code})", signature_pattern=FOUND
    )


class TestVerdicts:
    def test_exit_0_is_clean(self):
        assert exits(0, "stream: OK\n").scan(b"x") == []

    def test_exit_1_names_what_matched(self):
        assert exits(1, "stream: Eicar-Signature FOUND\n").scan(b"x") == ["Eicar-Signature"]

    def test_exit_1_without_a_name_is_still_a_detection(self):
        names = exits(1, "something odd\n").scan(b"x")
        assert names and all(isinstance(n, str) for n in names)

    @pytest.mark.parametrize("code", [2, 3, 127, 255])
    def test_any_other_exit_code_raises(self, code):
        with pytest.raises(ScanError):
            exits(code).scan(b"x")

    def test_clean_exit_that_names_a_signature_raises(self):
        with pytest.raises(ScanError):
            exits(0, "stream: Eicar-Signature FOUND\n").scan(b"x")

    @pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
    def test_a_killed_scanner_raises(self):
        with pytest.raises(ScanError):
            script("import os, signal; os.kill(os.getpid(), signal.SIGKILL)").scan(b"x")

    def test_custom_exit_codes(self):
        s = script("import sys; sys.exit(10)", clean_exit_codes=[10], detected_exit_codes=[20])
        assert s.scan(b"x") == []


class TestStdin:
    def test_the_exact_bytes_arrive_on_stdin(self):
        data = os.urandom(200_000)
        digest = hashlib.sha256(data).hexdigest()
        code = (
            "import sys, hashlib; "
            "got = hashlib.sha256(sys.stdin.buffer.read()).hexdigest(); "
            f"sys.exit(0 if got == {digest!r} else 2)"
        )
        assert script(code).scan(data) == []


class TestFileMode:
    CODE = (
        "import sys, os, stat, hashlib; path = sys.argv[1]; open(sys.argv[2], 'w').write(path); "
        "data = open(path, 'rb').read(); mode = stat.S_IMODE(os.stat(path).st_mode); "
        "sys.stdin.read() and sys.exit(5); "
        "sys.exit(0 if hashlib.sha256(data).hexdigest() == sys.argv[3] "
        "and (os.name == 'nt' or mode == 0o600) else 4)"
    )

    def run(self, tmp_path, data, code=None, **kw):
        report = tmp_path / "path.txt"
        digest = hashlib.sha256(data).hexdigest()
        s = script(code or self.CODE, "{file}", str(report), digest, input="file", **kw)
        try:
            return s.scan(data)
        finally:
            self.path = report.read_text() if report.exists() else None

    def test_a_private_file_with_the_exact_bytes_is_scanned_then_deleted(self, tmp_path):
        assert self.run(tmp_path, os.urandom(50_000)) == []
        assert self.path and not os.path.exists(self.path)

    def test_the_file_is_deleted_after_a_failure(self, tmp_path):
        with pytest.raises(ScanError):
            self.run(
                tmp_path,
                b"x",
                code="import sys; open(sys.argv[2], 'w').write(sys.argv[1]); sys.exit(9)",
            )
        assert self.path and not os.path.exists(self.path)

    def test_the_file_is_deleted_after_a_timeout(self, tmp_path):
        code = "import sys, time; open(sys.argv[2], 'w').write(sys.argv[1]); time.sleep(10)"
        with pytest.raises(ScanError):
            self.run(tmp_path, b"x", code=code, timeout=1)
        assert self.path and not os.path.exists(self.path)

    def test_the_placeholder_can_sit_inside_an_argument(self, tmp_path):
        code = "import sys; sys.exit(0 if open(sys.argv[1][7:], 'rb').read() == b'hi' else 2)"
        s = script(code, "--file={file}", input="file")
        assert s.scan(b"hi") == []


class TestFailures:
    def test_a_hang_is_killed_within_the_budget(self):
        start = time.monotonic()
        with pytest.raises(ScanError):
            script("import time; time.sleep(10)", timeout=1).scan(b"x")
        assert time.monotonic() - start < 4

    def test_a_scanner_removed_after_start_up_raises(self, tmp_path):
        exe = tmp_path / "scan"
        exe.write_text("#!/bin/sh\nexit 0\n")
        exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
        if os.name == "nt":
            pytest.skip("POSIX shell script")
        s = CommandScanner([str(exe)])
        exe.unlink()
        with pytest.raises(ScanError):
            s.scan(b"x")


class TestConfiguration:
    @pytest.mark.parametrize(
        "kw",
        [
            {"argv": []},
            {"argv": "clamscan -"},  # a string, not a list: there is no shell to split it
            {"argv": [PY, 3]},
            {"argv": ["no-such-scanner-anywhere"]},
            {"argv": [PY, "{file}"]},  # placeholder without input=file
            {"argv": [PY], "input": "file"},  # input=file without the placeholder
            {"argv": [PY, "{file}", "{file}"], "input": "file"},
            {"argv": [PY], "input": "pipe"},
            {"argv": [PY], "clean_exit_codes": []},
            {"argv": [PY], "detected_exit_codes": [0]},  # overlaps clean
            {"argv": [PY], "clean_exit_codes": [256]},
            {"argv": [PY], "clean_exit_codes": [True]},
            {"argv": [PY], "clean_exit_codes": 0},
            {"argv": [PY], "signature_pattern": "("},
            {"argv": [PY], "signature_pattern": "FOUND"},  # needs exactly one group
            {"argv": [PY], "signature_pattern": "(a)(b)"},
            {"argv": [PY], "timeout": 0},
        ],
        ids=repr,
    )
    def test_bad_settings_are_refused(self, kw):
        with pytest.raises(ValueError):
            CommandScanner(**kw)

    def test_the_program_is_resolved_once_at_start_up(self):
        assert os.path.isabs(CommandScanner([os.path.basename(PY)]).argv[0])


class TestEndToEnd:
    def test_a_detection_fails_the_upload(self):
        result = UploadSentinel(scan_malware=exits(1, "x: EICAR FOUND\n")).validate_bytes(
            b"%PDF-1.4 x", "a.pdf"
        )
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_a_broken_scanner_fails_the_upload(self):
        result = UploadSentinel(scan_malware=exits(2)).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)
