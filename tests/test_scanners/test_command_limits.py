"""The command scanner's limits: memory, leftover processes and what the program can see.

Hostile inputs: a scanner that floods its output (only 1 MiB may ever be held), a scanner that
starts a helper and then hangs (the helper must not outlive the timeout), and a scanner that reads
the service's environment (API keys and key passwords must not reach it unless named).
"""

from __future__ import annotations

import contextlib
import os
import sys
import time
import tracemalloc

import pytest

from upload_sentinel.policy import Policy
from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners.command import MAX_OUTPUT, CommandScanner

PY = sys.executable


def running(pid: int) -> bool:
    """True if the process exists and is not a zombie. A killed helper whose parent is gone
    stays a zombie until init reaps it, which can take a moment on a loaded machine; it is
    dead all the same."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        with open(f"/proc/{pid}/stat") as f:  # Linux: the state follows the ")" of the name
            return f.read().rpartition(")")[2].split()[0] != "Z"
    except OSError:  # no /proc (macOS): kill(pid, 0) is all we have
        return True


def script(code: str, **kw) -> CommandScanner:
    return CommandScanner([PY, "-c", code], **kw)


class TestOutput:
    def test_a_flood_of_output_is_not_held_in_memory(self):
        flood = script(
            "import sys\nfor _ in range(64): sys.stdout.write('x' * (1 << 20))\nsys.exit(0)",
            timeout=30,
        )
        tracemalloc.start()
        try:
            assert flood.scan(b"x") == []
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak < 16 * 1024 * 1024, f"held {peak / 1e6:.0f} MB of output"

    def test_names_past_the_cap_are_not_read(self):
        late = script(
            "import sys\n"
            "sys.stdout.write('x' * (2 << 20) + '\\nstream: Evil FOUND\\n')\n"
            "sys.exit(1)",
            signature_pattern=r": (.+) FOUND$",
        )
        assert late.scan(b"x") == ["exit code 1"]

    def test_a_clean_exit_with_output_past_the_cap_raises_when_names_are_searched(self):
        late = script(
            "import sys\n"
            "sys.stdout.write('x' * (2 << 20) + '\\nstream: Evil FOUND\\n')\n"
            "sys.exit(0)",
            signature_pattern=r": (.+) FOUND$",
        )
        with pytest.raises(ScanError, match="output"):
            late.scan(b"x")

    def test_a_clean_exit_with_output_just_at_the_cap_is_clean(self):
        exact = script(
            f"import sys\nsys.stdout.write('x' * {MAX_OUTPUT})\nsys.exit(0)",
            signature_pattern=r": (.+) FOUND$",
        )
        assert exact.scan(b"x") == []

    def test_a_clean_exit_with_long_output_is_clean_when_names_are_not_searched(self):
        long = script("import sys\nsys.stdout.write('x' * (2 << 20))\nsys.exit(0)")
        assert long.scan(b"x") == []


@pytest.mark.skipif(os.name == "nt", reason="process groups are POSIX")
class TestLeftovers:
    def test_a_helper_does_not_outlive_the_timeout(self, tmp_path):
        pidfile = tmp_path / "helper.pid"
        code = (
            "import subprocess, sys, time\n"
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
            "time.sleep(30)\n"
        )
        with pytest.raises(ScanError):
            script(code, timeout=2).scan(b"x")
        pid = int(pidfile.read_text())
        for _ in range(100):
            if not running(pid):
                return
            time.sleep(0.05)
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, 9)
        pytest.fail("the helper process was still running after the timeout")


class TestEnvironment:
    SHOW = (
        "import os, sys\nv = os.environ.get('SECRET_TOKEN')\n"
        "v and print(f'x: {v} FOUND')\nsys.exit(1 if v else 0)"
    )

    def test_secrets_in_the_environment_do_not_reach_the_scanner(self, monkeypatch):
        monkeypatch.setenv("SECRET_TOKEN", "s3cret")
        assert script(self.SHOW, signature_pattern=r": (.+) FOUND$").scan(b"x") == []

    def test_a_named_variable_is_passed(self, monkeypatch):
        monkeypatch.setenv("SECRET_TOKEN", "s3cret")
        scanner = script(self.SHOW, signature_pattern=r": (.+) FOUND$", pass_env=["SECRET_TOKEN"])
        assert scanner.scan(b"x") == ["s3cret"]

    def test_path_still_reaches_the_scanner(self):
        code = "import os, sys\nsys.exit(0 if os.environ.get('PATH') else 2)"
        assert script(code).scan(b"x") == []

    @pytest.mark.parametrize("bad", [["1X"], ["A=B"], [""], "PATH", [1]])
    def test_bad_names_are_refused(self, bad):
        with pytest.raises(ValueError):
            script("pass", pass_env=bad)

    def test_pass_env_in_a_policy(self):
        policy = Policy._from_dict(
            {
                "rules": {
                    "malware": {
                        "engine": "command",
                        "command": {"argv": ["s"], "pass_env": ["CLAMD_CONF"]},
                    }
                }
            }
        )
        assert policy.malware_command["pass_env"] == ["CLAMD_CONF"]
        with pytest.raises(ValueError):
            Policy._from_dict(
                {
                    "rules": {
                        "malware": {
                            "engine": "command",
                            "command": {"argv": ["s"], "pass_env": ["1X"]},
                        }
                    }
                }
            )
