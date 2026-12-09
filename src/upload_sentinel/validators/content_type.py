"""Content-Type validation — OWASP File Upload Cheat Sheet §Content-Type Validation.

Validates the Content-Type header sent by the client. This is explicitly
NOT a security control — OWASP says the Content-Type can be spoofed and
should only be used for user experience (catching accidental wrong uploads).

OWASP Reference:
    "Content-Type validation is useful as a quick check against accidental
    wrong uploads, but never a security control. Prefer allowlists."
"""

from __future__ import annotations

from pathlib import Path

from upload_sentinel.models import ValidationFinding, ValidationSeverity

OWASP_REF = "Content-Type Validation"

# Mapping of extensions to expected MIME types
EXTENSION_TO_MIME: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".gif": {"image/gif"},
    ".bmp": {"image/bmp", "image/x-ms-bmp"},
    ".webp": {"image/webp"},
    ".svg": {"image/svg+xml"},
    ".tiff": {"image/tiff"},
    ".tif": {"image/tiff"},
    ".ico": {"image/x-icon", "image/vnd.microsoft.icon"},
    ".doc": {"application/msword"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    ".xls": {"application/vnd.ms-excel"},
    ".xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    ".ppt": {"application/vnd.ms-powerpoint"},
    ".pptx": {"application/vnd.openxmlformats-officedocument.presentationml.presentation"},
    ".csv": {"text/csv", "application/csv"},
    ".txt": {"text/plain"},
    ".json": {"application/json"},
    ".xml": {"application/xml", "text/xml"},
    ".html": {"text/html"},
    ".zip": {"application/zip", "application/x-zip-compressed"},
    ".gz": {"application/gzip", "application/x-gzip"},
    ".tar": {"application/x-tar"},
    ".mp3": {"audio/mpeg"},
    ".wav": {"audio/wav", "audio/x-wav"},
    ".mp4": {"video/mp4"},
    ".mov": {"video/quicktime"},
    ".avi": {"video/x-msvideo"},
    ".webm": {"video/webm"},
}


class ContentTypeValidator:
    """Validates Content-Type headers against an allowlist.

    Per OWASP, this is a usability check, not a security control.
    The Content-Type header is client-supplied and trivially spoofed.
    """

    def __init__(self, allowed: list[str] | None = None) -> None:
        self.allowed = {ct.lower() for ct in allowed} if allowed else None

    def validate(
        self,
        file_path: str | Path,
        content_type: str | None = None,
    ) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        path = Path(file_path)
        ext = path.suffix.lower()

        if content_type is None:
            findings.append(
                ValidationFinding(
                    check="content_type",
                    severity=ValidationSeverity.LOW,
                    message=(
                        "No Content-Type provided — cannot validate (this is expected for CLI "
                        "usage)"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=True,
                    details=(
                        "Content-Type validation requires the HTTP header from the upload request."
                    ),
                )
            )
            return findings

        ct = content_type.lower().split(";")[0].strip()  # Strip charset etc.

        # Check against allowlist
        if self.allowed:
            passed = ct in self.allowed
            findings.append(
                ValidationFinding(
                    check="content_type_allowlist",
                    severity=ValidationSeverity.HIGH if not passed else ValidationSeverity.INFO,
                    message=(
                        f"Content-Type '{ct}' is in the allowlist"
                        if passed
                        else f"Content-Type '{ct}' is NOT in the allowlist"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=passed,
                    details=(
                        "Remember: Content-Type is client-supplied and easily spoofed. "
                        "This check catches accidental wrong uploads, not attacks."
                    ),
                )
            )

        # Cross-reference with file extension
        expected_mimes = EXTENSION_TO_MIME.get(ext)
        if expected_mimes and ct not in expected_mimes:
            findings.append(
                ValidationFinding(
                    check="content_type_extension_mismatch",
                    severity=ValidationSeverity.MEDIUM,
                    message=(
                        f"Content-Type '{ct}' does not match extension '{ext}'. "
                        f"Expected one of: {sorted(expected_mimes)}"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=False,
                    details=(
                        "Mismatch between Content-Type and file extension may indicate spoofing."
                    ),
                )
            )
        elif expected_mimes:
            findings.append(
                ValidationFinding(
                    check="content_type_extension_match",
                    severity=ValidationSeverity.INFO,
                    message=f"Content-Type '{ct}' matches extension '{ext}'",
                    owasp_reference=OWASP_REF,
                    passed=True,
                )
            )

        return findings
