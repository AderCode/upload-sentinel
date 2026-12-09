"""File size validation — OWASP File Upload Cheat Sheet §Upload and Download Limits.

Enforces maximum file size limits to prevent storage exhaustion and DoS attacks.

OWASP Reference:
    "Set a file size limit to protect storage. For archives, measure size after
    decompression, using secure methods."
"""

from __future__ import annotations

import re
from pathlib import Path

from upload_sentinel.models import ValidationFinding, ValidationSeverity

OWASP_REF = "Upload and Download Limits"

# Size multipliers
SIZE_UNITS: dict[str, int] = {
    "B": 1,
    "KB": 1024,
    "MB": 1024**2,
    "GB": 1024**3,
}

SIZE_PATTERN = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(B|KB|MB|GB)\s*$", re.IGNORECASE)


def parse_size(size: int | str) -> int:
    """Parse a human-readable size string to bytes.

    Accepts: "10MB", "500KB", "1GB", "1024", or an integer.
    """
    if isinstance(size, int):
        return size

    match = SIZE_PATTERN.match(str(size))
    if match:
        value = float(match.group(1))
        unit = match.group(2).upper()
        return int(value * SIZE_UNITS[unit])

    # Try parsing as a plain number (bytes)
    try:
        return int(size)
    except ValueError as err:
        raise ValueError(
            f"Invalid size format: '{size}'. Use format like '10MB', '500KB', or bytes as integer."
        ) from err


def format_size(size_bytes: int) -> str:
    """Format bytes as a human-readable string."""
    if size_bytes >= SIZE_UNITS["GB"]:
        return f"{size_bytes / SIZE_UNITS['GB']:.1f} GB"
    elif size_bytes >= SIZE_UNITS["MB"]:
        return f"{size_bytes / SIZE_UNITS['MB']:.1f} MB"
    elif size_bytes >= SIZE_UNITS["KB"]:
        return f"{size_bytes / SIZE_UNITS['KB']:.1f} KB"
    return f"{size_bytes} B"


class FileSizeValidator:
    """Validates file size against a configured maximum."""

    def __init__(self, max_size: int | str = "10MB") -> None:
        self.max_bytes = parse_size(max_size)

    def validate(self, file_path: str | Path) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        path = Path(file_path)

        try:
            file_size = path.stat().st_size
        except OSError as e:
            findings.append(
                ValidationFinding(
                    check="file_size",
                    severity=ValidationSeverity.HIGH,
                    message=f"Could not determine file size: {e}",
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )
            return findings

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
