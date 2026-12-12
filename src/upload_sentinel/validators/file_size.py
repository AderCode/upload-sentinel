"""File size validation — OWASP File Upload Cheat Sheet §Upload and Download Limits.

Enforces maximum file size limits to prevent storage exhaustion and DoS attacks.

OWASP Reference:
    "Set a file size limit to protect storage. For archives, measure size after
    decompression, using secure methods."
"""

from __future__ import annotations

import re
from fractions import Fraction

from upload_sentinel import _spec
from upload_sentinel.models import UploadInput, ValidationFinding, ValidationSeverity

#: Default upload size limit in bytes (``limits.default_max_file_size``, 10 MB).
MAX_FILE_SIZE = int(_spec.rules()["limits"]["default_max_file_size"])

#: Largest size a setting may name (``limits.max_size_setting``, 2**53 bytes, 8 PB): larger
#: values are refused when set. 2**53 is the largest integer every JSON reader holds exactly.
MAX_SIZE_SETTING = int(_spec.rules()["limits"]["max_size_setting"])

OWASP_REF = "Upload and Download Limits"

# Size multipliers
SIZE_UNITS: dict[str, int] = {
    "B": 1,
    "KB": 1024,
    "MB": 1024**2,
    "GB": 1024**3,
}

# ASCII digits and ASCII-only case-insensitivity (a plain \d would accept other scripts'
# digits and IGNORECASE would accept e.g. the Kelvin sign for "K"). Whitespace is the
# spec's ASCII set. A missing unit means bytes.
SIZE_PATTERN = re.compile(
    r"[ \t\n\r\f\v]*([0-9]+(?:\.[0-9]+)?)[ \t\n\r\f\v]*(B|KB|MB|GB)?[ \t\n\r\f\v]*",
    re.IGNORECASE | re.ASCII,
)


def parse_size(size: int | str) -> int:
    """Parse a human-readable size to bytes (value * unit, truncated toward zero).

    Accepts: "10MB", "500KB", "1.5GB", "1024", or a non-negative integer.
    """
    if isinstance(size, bool):
        raise ValueError(f"Invalid size: {size!r}")
    if isinstance(size, int):
        if size < 0:
            raise ValueError(f"Invalid size: {size}. Size cannot be negative.")
        return size

    match = SIZE_PATTERN.fullmatch(str(size))
    if not match:
        raise ValueError(
            f"Invalid size format: '{size}'. Use format like '10MB', '500KB', or bytes as integer."
        )
    unit = (match.group(2) or "B").upper()
    # Exact arithmetic: a float overflows (and raises) on a number of a few hundred
    # digits, and rounds long fractions.
    return int(Fraction(match.group(1)) * SIZE_UNITS[unit])


def parse_size_setting(size: int | str, name: str) -> int:
    """Parse a size setting (as parse_size) that must be at least 1 byte and at most
    MAX_SIZE_SETTING; anything else is a ValueError naming the setting."""
    try:
        value = parse_size(size)
    except ValueError as exc:
        raise ValueError(f"{name}: {exc}") from None
    if not 1 <= value <= MAX_SIZE_SETTING:
        raise ValueError(f"{name} must be at least 1 byte and at most {MAX_SIZE_SETTING} bytes")
    return value


def format_size(size_bytes: int) -> str:
    """Format bytes as a human-readable string, to one decimal place (rounded half to even, as
    the float formula did); integer arithmetic, so no size is too large to format."""
    for unit in ("GB", "MB", "KB"):
        divisor = SIZE_UNITS[unit]
        if size_bytes >= divisor:
            tenths, rest = divmod(size_bytes * 10, divisor)
            if rest * 2 > divisor or (rest * 2 == divisor and tenths % 2):
                tenths += 1
            return f"{tenths // 10}.{tenths % 10} {unit}"
    return f"{size_bytes} B"


class FileSizeValidator:
    """Validates file size against a configured maximum."""

    def __init__(self, max_size: int | str = MAX_FILE_SIZE) -> None:
        self.max_bytes = parse_size_setting(max_size, "max_file_size")

    def validate(self, upload: UploadInput) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        file_size = upload.size

        if file_size == 0:
            findings.append(
                ValidationFinding(
                    check="file_size_empty",
                    severity=ValidationSeverity.HIGH,
                    message="File is empty (0 bytes)",
                    owasp_reference=OWASP_REF,
                    passed=False,
                    details="Empty files should typically be rejected.",
                )
            )

        if file_size > self.max_bytes:
            findings.append(
                ValidationFinding(
                    check="file_size",
                    severity=ValidationSeverity.HIGH,
                    message=(
                        f"File size ({format_size(file_size)}) exceeds maximum "
                        f"({format_size(self.max_bytes)})"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )
        else:
            findings.append(
                ValidationFinding(
                    check="file_size",
                    severity=ValidationSeverity.INFO,
                    message=(
                        f"File size OK: {format_size(file_size)} "
                        f"(max: {format_size(self.max_bytes)})"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=True,
                )
            )

        return findings
