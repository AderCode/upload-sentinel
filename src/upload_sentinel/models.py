"""Shared data models for Upload Sentinel."""

from __future__ import annotations

import enum
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from upload_sentinel import _spec


class ValidationSeverity(enum.Enum):
    """Severity levels for validation findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class UploadInput:
    """What validators look at: a client-supplied filename and the file's bytes.

    ``filename`` is untrusted and used verbatim (it is never turned into a path).
    ``size`` is the file's true size; ``data`` may be shorter if it was truncated to
    bound memory, in which case deep content inspection is skipped and fails closed.
    """

    filename: str
    data: bytes
    content_type: str | None = None
    size: int = -1

    def __post_init__(self) -> None:
        # Checked here, so a wrong type fails with a clear message, not deep inside a check.
        if not isinstance(self.data, (bytes, bytearray)):
            raise TypeError(f"data must be bytes, not {type(self.data).__name__}")
        if not isinstance(self.filename, str):
            raise TypeError(f"filename must be a str, not {type(self.filename).__name__}")
        if self.content_type is not None and not isinstance(self.content_type, str):
            raise TypeError(
                f"content_type must be a str or None, not {type(self.content_type).__name__}"
            )
        if not isinstance(self.size, int) or isinstance(self.size, bool):
            raise TypeError(f"size must be an int, not {type(self.size).__name__}")
        if self.size < 0:
            self.size = len(self.data)

    @property
    def truncated(self) -> bool:
        return len(self.data) < self.size

    @classmethod
    def from_path(
        cls,
        path: str | Path,
        content_type: str | None = None,
        max_bytes: int | None = None,
    ) -> UploadInput:
        """Read a file from disk, loading at most ``max_bytes`` of it (default 10 MB)."""
        p = Path(path)
        if max_bytes is None:
            max_bytes = int(_spec.rules()["limits"]["default_max_file_size"])
        # Opened without blocking and checked before reading: a FIFO or device would block or
        # never end, and is not an uploaded file.
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"Not a regular file: {p}")
            f = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
        with f:
            size = os.fstat(f.fileno()).st_size
            # Never ask for more than the file holds (plus one byte, to see it grew): read(n)
            # sets aside n bytes first, which fails for a large limit even on a small file.
            data = f.read(min(max_bytes, size + 1))
            parts = [data]
            got = len(data)
            while got < max_bytes and (chunk := f.read(min(max_bytes - got, 1 << 20))):
                parts.append(chunk)
                got += len(chunk)
            if len(parts) > 1:
                data = b"".join(parts)
            # If we stopped at the cap, look for more. A file that grew after its size was
            # measured must not look complete, or content checks would vouch for a cut-off file.
            more = f.read(1) if len(data) >= max_bytes else b""
        size = max(size, len(data) + (1 if more else 0))
        return cls(filename=p.name, data=data, content_type=content_type, size=size)


@dataclass
class ValidationFinding:
    """A single finding from a validation check."""

    check: str
    severity: ValidationSeverity
    message: str
    owasp_reference: str
    passed: bool
    details: str | None = None


@dataclass
class ValidationResult:
    """Aggregated result of all validation checks on a file."""

    filename: str
    file_size: int
    findings: list[ValidationFinding] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """True if no critical or high severity findings failed."""
        return not any(
            not f.passed and f.severity in (ValidationSeverity.CRITICAL, ValidationSeverity.HIGH)
            for f in self.findings
        )

    @property
    def failed_checks(self) -> list[ValidationFinding]:
        return [f for f in self.findings if not f.passed]

    @property
    def passed_checks(self) -> list[ValidationFinding]:
        return [f for f in self.findings if f.passed]

    def to_dict(self, strict: bool = False) -> dict:  # type: ignore[type-arg]
        """JSON-serialisable form (shared by the CLI's --json output and the HTTP server).

        With ``strict`` the result only counts as passed if no check failed at all.
        """
        return {
            "filename": self.filename,
            "file_size": self.file_size,
            "passed": not self.failed_checks if strict else self.passed,
            "findings": [
                {
                    "check": f.check,
                    "severity": f.severity.value,
                    "message": f.message,
                    "passed": f.passed,
                    "owasp_reference": f.owasp_reference,
                    "details": f.details,
                }
                for f in self.findings
            ],
        }
