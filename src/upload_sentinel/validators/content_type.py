"""Content-Type validation — OWASP File Upload Cheat Sheet §Content-Type Validation.

Validates the Content-Type header sent by the client. This is explicitly
NOT a security control — OWASP says the Content-Type can be spoofed and
should only be used for user experience (catching accidental wrong uploads).

OWASP Reference:
    "Content-Type validation is useful as a quick check against accidental
    wrong uploads, but never a security control. Prefer allowlists."
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from upload_sentinel import _spec
from upload_sentinel.models import UploadInput, ValidationFinding, ValidationSeverity
from upload_sentinel.textutil import ascii_lower, basename, type_ext

if TYPE_CHECKING:
    from collections.abc import Sequence

OWASP_REF = "Content-Type Validation"

# Expected MIME types per extension (spec/data/mime_types.json)
EXTENSION_TO_MIME: dict[str, set[str]] = _spec.mime_types()


class ContentTypeValidator:
    """Validates Content-Type headers against an allowlist.

    Per OWASP, this is a usability check, not a security control.
    The Content-Type header is client-supplied and trivially spoofed.
    """

    def __init__(self, allowed: Sequence[str] | None = None) -> None:
        self.allowed = {ascii_lower(ct) for ct in allowed} if allowed else None

    def validate(self, upload: UploadInput) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        ext = type_ext(basename(upload.filename))
        content_type = upload.content_type

        if content_type is None and self.allowed:
            # An allowlist was asked for: a request without the header cannot meet it.
            findings.append(
                ValidationFinding(
                    check="content_type_allowlist",
                    severity=ValidationSeverity.HIGH,
                    message="No Content-Type was sent, so it cannot be in the allowlist",
                    owasp_reference=OWASP_REF,
                    passed=False,
                    details="From the command line, pass it with --content-type.",
                )
            )
            return findings
        if content_type is None:
            findings.append(
                ValidationFinding(
                    check="content_type",
                    severity=ValidationSeverity.LOW,
                    message=(
                        "No Content-Type provided — cannot validate "
                        "(this is expected for CLI usage)"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=True,
                    details=(
                        "Content-Type validation requires the HTTP header from the upload request."
                    ),
                )
            )
            return findings

        # Drop parameters (charset etc.), trim spaces/tabs, ASCII-lowercase.
        ct = ascii_lower(content_type.split(";")[0].strip(" \t"))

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
