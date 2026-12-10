"""Command engine: run a scanner program and read its verdict from the exit code.

For command-line scanners that have no daemon, ICAP or HTTP interface. The program is started
directly, never through a shell, and found on ``PATH`` once, at start-up. The verdict comes from
the exit code alone: a configured clean code is clean, a configured detected code is a detection,
and anything else (another code, a signal, a timeout, a program that cannot start) raises.

By default the bytes go to the program's stdin and nothing is written to disk. Some scanners only
take a file path; ``input="file"`` is the opt-in exception: the bytes go to a private temporary
file (mode 0600, random name, never the upload's filename) whose path replaces ``{file}`` in the
arguments, and the file is deleted after every scan, whatever happened.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from typing import TYPE_CHECKING

from upload_sentinel.scanners.errors import ScanError

if TYPE_CHECKING:
    from collections.abc import Sequence

PLACEHOLDER = "{file}"
MAX_OUTPUT = 1024 * 1024  # output beyond this is not searched for signature names


def _exit_codes(name: str, codes: Sequence[int]) -> frozenset[int]:
    if not isinstance(codes, (list, tuple)) or not codes:
        raise ValueError(f"{name} must be a non-empty list of exit codes")
    if not all(type(c) is int and 0 <= c <= 255 for c in codes):
        raise ValueError(f"{name} must hold whole numbers from 0 to 255")
    return frozenset(codes)


def check_command_settings(
    argv: Sequence[str],
    input: str,  # noqa: A002 - the policy key's name
    clean_exit_codes: Sequence[int],
    detected_exit_codes: Sequence[int],
    signature_pattern: str | None,
) -> tuple[frozenset[int], frozenset[int], re.Pattern[str] | None]:
    """Check every setting except whether the program exists (that waits for start-up)."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("argv must be a non-empty list: the program, then its arguments")
    if not all(isinstance(a, str) and a for a in argv):
        raise ValueError("every item in argv must be a non-empty string")
    if input not in ("stdin", "file"):
        raise ValueError(f"input must be 'stdin' or 'file', got {input!r}")
    placeholders = sum(a.count(PLACEHOLDER) for a in argv)
    if input == "file" and placeholders != 1:
        raise ValueError("input: file needs exactly one {file} in argv")
    if input == "stdin" and placeholders:
        raise ValueError("{file} in argv needs input: file")
    clean = _exit_codes("clean_exit_codes", clean_exit_codes)
    detected = _exit_codes("detected_exit_codes", detected_exit_codes)
    if clean & detected:
        raise ValueError("clean_exit_codes and detected_exit_codes must not share a code")
    pattern = None
    if signature_pattern is not None:
        try:
            pattern = re.compile(signature_pattern, re.MULTILINE)
        except (re.error, TypeError) as exc:
            raise ValueError(f"signature_pattern is not a valid regular expression: {exc}") from exc
        if pattern.groups != 1:
            raise ValueError("signature_pattern must have exactly one group")
    return clean, detected, pattern


class CommandScanner:
    """Scan by running a program.

    ``argv`` is the program and its arguments as a list (there is no shell). ``input`` is
    ``"stdin"`` (default) or ``"file"``, which needs exactly one ``{file}`` in ``argv``, alone or
    inside an argument such as ``--file={file}``. ``signature_pattern`` (optional) is a regular
    expression with one group, matched against each line of standard output to name what was
    found. ``timeout`` is the budget in seconds; the program is killed when it runs out.
    """

    def __init__(
        self,
        argv: Sequence[str],
        *,
        input: str = "stdin",  # noqa: A002 - the policy key's name
        clean_exit_codes: Sequence[int] = (0,),
        detected_exit_codes: Sequence[int] = (1,),
        signature_pattern: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.clean, self.detected, self.pattern = check_command_settings(
            argv, input, clean_exit_codes, detected_exit_codes, signature_pattern
        )
        program = shutil.which(argv[0])
        if program is None:
            raise ValueError(f"scanner program not found or not executable: {argv[0]!r}")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not timeout > 0:
            raise ValueError("timeout must be a positive number of seconds")
        if timeout == float("inf"):
            raise ValueError("timeout must be finite")
        self.argv = [os.path.abspath(program), *argv[1:]]
        self.input = input
        self.timeout = float(timeout)

    def scan(self, data: bytes) -> list[str]:
        if self.input == "stdin":
            return self._verdict(*self._run(self.argv, data))
        fd, path = tempfile.mkstemp(prefix="upload-sentinel-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            argv = [a.replace(PLACEHOLDER, path) for a in self.argv]
            return self._verdict(*self._run(argv, None))
        finally:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as exc:  # never report a verdict while the upload is left on disk
                raise ScanError(f"could not delete the temporary file: {exc}") from exc

    def _run(self, argv: list[str], data: bytes | None) -> tuple[int, bytes]:
        try:
            done = subprocess.run(  # noqa: S603 - no shell; argv comes from the policy
                argv,
                input=data if data is not None else None,
                stdin=subprocess.DEVNULL if data is None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScanError("scan timed out") from exc
        except OSError as exc:
            raise ScanError(f"the scanner program could not run: {type(exc).__name__}") from exc
        return done.returncode, done.stdout[:MAX_OUTPUT]

    def _verdict(self, code: int, output: bytes) -> list[str]:
        names = []
        if self.pattern is not None:
            text = output.decode("utf-8", "replace").replace("\r\n", "\n")
            names = [m.group(1).strip() for m in self.pattern.finditer(text) if m.group(1).strip()]
        if code in self.clean:
            if names:
                raise ScanError("the scanner exited clean but named a signature")
            return []
        if code in self.detected:
            return names or [f"exit code {code}"]
        raise ScanError(f"the scanner exited with code {code}")
