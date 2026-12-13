"""Command engine: run a scanner program and read its verdict from the exit code.

For command-line scanners that have no daemon, ICAP or HTTP interface. The program is started
directly, never through a shell, and found on ``PATH`` once, at start-up. The verdict comes from
the exit code alone: a configured clean code is clean, a configured detected code is a detection,
and anything else (another code, a signal, a timeout, a program that cannot start) raises.

By default the bytes go to the program's stdin and nothing is written to disk. Some scanners only
take a file path; ``input="file"`` is the opt-in exception: the bytes go to a private temporary
file (mode 0600, random name, never the upload's filename) whose path replaces ``{file}`` in the
arguments, and the file is deleted after every scan, whatever happened.

The program sees only a minimal environment (``PATH``, ``HOME``, locale and temporary-directory
variables) plus any names in ``pass_env``, so the service's API keys and passwords never reach
it. Its output is read as it arrives and only the first ``MAX_OUTPUT`` bytes are kept; with a
``signature_pattern``, a clean exit with more output than that raises. On POSIX
it runs in its own process group, which is killed when the scan ends, so a helper it started
cannot outlive the scan.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import TYPE_CHECKING

from upload_sentinel.scanners._common import check_timeout
from upload_sentinel.scanners.errors import ScanError
from upload_sentinel.textutil import ENV_NAME

if TYPE_CHECKING:
    from collections.abc import Sequence

PLACEHOLDER = "{file}"
MAX_OUTPUT = 1024 * 1024  # output beyond this is read and dropped, never held or searched
# Passed through to the program by default: what finding programs and writing temporary files
# need, and nothing that could hold a secret.
BASE_ENV = (
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP", "TEMP",
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
)  # fmt: skip
_POSIX = os.name == "posix"
# Wait for the exit without reaping it, so the process group id cannot be reused before the
# group is killed (a zombie leader keeps it reserved).
_CAN_PEEK = _POSIX and hasattr(os, "waitid") and hasattr(os, "WNOWAIT")


def check_pass_env(pass_env: Sequence[str]) -> tuple[str, ...]:
    """Validate the extra environment variable names a scanner may see."""
    if not isinstance(pass_env, (list, tuple)):
        raise ValueError("pass_env must be a list of environment variable names")
    for name in pass_env:
        if not isinstance(name, str) or not ENV_NAME.fullmatch(name):
            raise ValueError(f"pass_env holds an invalid environment variable name: {name!r}")
    return tuple(pass_env)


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
        pass_env: Sequence[str] = (),
        timeout: float = 10.0,
    ) -> None:
        self.clean, self.detected, self.pattern = check_command_settings(
            argv, input, clean_exit_codes, detected_exit_codes, signature_pattern
        )
        self.pass_env = check_pass_env(pass_env)
        program = shutil.which(argv[0])
        if program is None:
            raise ValueError(f"scanner program not found or not executable: {argv[0]!r}")
        self.timeout = check_timeout(timeout)
        self.argv = [os.path.abspath(program), *argv[1:]]
        self.input = input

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

    def _env(self) -> dict[str, str]:
        names = (*BASE_ENV, *self.pass_env)
        return {name: os.environ[name] for name in names if name in os.environ}

    def _run(self, argv: list[str], data: bytes | None) -> tuple[int, bytes, bool]:
        """The exit code, the first ``MAX_OUTPUT`` bytes of output, and whether there was more."""
        try:
            proc = subprocess.Popen(  # noqa: S603 - no shell; argv comes from the policy
                argv,
                stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self._env(),
                start_new_session=_POSIX,  # its own process group, killed when the scan ends
            )
        except OSError as exc:
            raise ScanError(f"the scanner program could not run: {type(exc).__name__}") from exc
        kept = bytearray()
        dropped = [False]
        stdout, stdin = proc.stdout, proc.stdin
        if stdout is None:  # pragma: no cover - always a pipe, as requested above
            raise ScanError("the scanner's output could not be read")

        def read() -> None:
            while chunk := stdout.read(65536):
                room = max(0, MAX_OUTPUT - len(kept))
                kept.extend(chunk[:room])  # the rest is dropped
                if len(chunk) > room:
                    dropped[0] = True

        def write() -> None:
            # The program may stop reading early; its exit code still decides.
            with contextlib.suppress(OSError):
                if stdin is not None:
                    stdin.write(data or b"")
                    stdin.close()

        threads = [threading.Thread(target=read, daemon=True)]
        if data is not None:
            threads.append(threading.Thread(target=write, daemon=True))
        for t in threads:
            t.start()
        try:
            code = self._wait(proc)
        except subprocess.TimeoutExpired as exc:
            raise ScanError("scan timed out") from exc
        finally:
            for t in threads:
                t.join(timeout=5)
            # Close each pipe once its thread is done with it, so no descriptor is left for
            # the garbage collector. A pipe whose thread is still blocked stays open: closing
            # it under the thread is unsafe, and that scan raises just below.
            for pipe, thread in ((stdout, threads[0]), (stdin, threads[-1])):
                if pipe is not None and not thread.is_alive():
                    with contextlib.suppress(OSError):
                        pipe.close()
        if any(t.is_alive() for t in threads):
            raise ScanError("the scanner's output did not end after it exited")
        return code, bytes(kept), dropped[0]

    def _wait(self, proc: subprocess.Popen[bytes]) -> int:
        """The exit code. Whether the program exits or times out, its process group is killed
        while its id is still reserved, so helpers it started end with it. Raises
        TimeoutExpired after killing it when the budget runs out."""
        deadline = time.monotonic() + self.timeout
        if _CAN_PEEK:
            flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
            while os.waitid(os.P_PID, proc.pid, flags) is None:
                if time.monotonic() >= deadline:
                    self._kill_group(proc)
                    proc.wait()
                    raise subprocess.TimeoutExpired(proc.args, self.timeout)
                time.sleep(0.01)
            self._kill_group(proc)  # the leader has exited but is not reaped yet
            return proc.wait()
        try:
            return proc.wait(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self._kill_group(proc)  # still running, so its id is still its own
            proc.wait()
            raise

    @staticmethod
    def _kill_group(proc: subprocess.Popen[bytes]) -> None:
        if _POSIX:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
        else:
            with contextlib.suppress(OSError):
                proc.kill()

    def _verdict(self, code: int, output: bytes, dropped: bool) -> list[str]:
        names = []
        if self.pattern is not None:
            text = output.decode("utf-8", "replace").replace("\r\n", "\n")
            names = [m.group(1).strip() for m in self.pattern.finditer(text) if m.group(1).strip()]
        if code in self.clean:
            if names:
                raise ScanError("the scanner exited clean but named a signature")
            if self.pattern is not None and dropped:
                # Names are searched for; output that was not kept cannot be shown to have none.
                raise ScanError(
                    f"the scanner exited clean but its output was over {MAX_OUTPUT:,} bytes"
                )
            return []
        if code in self.detected:
            return names or [f"exit code {code}"]
        raise ScanError(f"the scanner exited with code {code}")
