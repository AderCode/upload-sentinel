"""Magic bytes validation — OWASP File Upload Cheat Sheet §File Signature Validation.

Validates that a file's content matches its claimed extension by checking
the file's magic bytes (header signature).

OWASP Reference:
    "Check the file's magic number (first few bytes) against the expected type.
    Don't rely on it alone, since it's easy to bypass."
"""

from __future__ import annotations

from upload_sentinel import _spec
from upload_sentinel.models import UploadInput, ValidationFinding, ValidationSeverity
from upload_sentinel.textutil import basename, split_ext

OWASP_REF = "File Signature Validation"

# Magic bytes database mapping extensions to their expected file signatures
# (spec/data/signatures.json). Format: {extension: [(offset, bytes, description), ...]}.
# A file matches if ANY signature in its extension's list matches.
SIGNATURES: dict[str, list[tuple[int, bytes, str]]] = _spec.signatures()

# RIFF is a generic container; the form type at bytes 8-12 says what it holds.
RIFF_FORM_TYPES: dict[str, bytes] = _spec.riff_form_types()

HEADER_READ_BYTES: int = _spec.rules()["limits"]["header_read_bytes"]


def signature_match(expected: list[tuple[int, bytes, str]], ext: str, header: bytes) -> str | None:
    """The description of the first signature in ``expected`` that ``header`` matches, or
    None. A ``RIFF`` signature also needs the extension's form type at bytes 8-12."""
    for offset, sig, desc in expected:
        if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
            form = RIFF_FORM_TYPES.get(ext)
            if sig == b"RIFF" and form is not None and header[8:12] != form:
                continue
            return desc
    return None


class MagicBytesValidator:
    """Validates file signatures (magic bytes) against expected types.

    This is a defense-in-depth measure. Magic bytes alone are not sufficient
    because they can be spoofed, but they catch naive extension-only attacks.
    """

    def __init__(
        self,
        extra_signatures: dict[str, list[tuple[int, bytes, str]]] | None = None,
        require_signature: bool = False,
    ) -> None:
        self.require_signature = require_signature
        self.signatures = dict(SIGNATURES)
        if extra_signatures:
            self.signatures.update(extra_signatures)

    def validate(self, upload: UploadInput) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        _, ext = split_ext(basename(upload.filename))

        if ext not in self.signatures:
            if self.require_signature:
                findings.append(
                    ValidationFinding(
                        check="magic_bytes",
                        severity=ValidationSeverity.HIGH,
                        message=f"No known signature for extension '{ext}': cannot verify its type",
                        owasp_reference=OWASP_REF,
                        passed=False,
                        details=(
                            "require_signature is on, so only types with a signature pass. "
                            "Allow only extensions that have one, or turn require_signature off."
                        ),
                    )
                )
                return findings
            findings.append(
                ValidationFinding(
                    check="magic_bytes",
                    severity=ValidationSeverity.LOW,
                    message=f"No known signature for extension '{ext}' — cannot verify file type",
                    owasp_reference=OWASP_REF,
                    passed=True,
                    details=(
                        "Upload Sentinel has no magic bytes entry for this extension. "
                        "Consider adding a custom signature if this is a common upload type."
                    ),
                )
            )
            return findings

        # Examine enough leading bytes to check all possible signatures for this extension
        expected = self.signatures[ext]
        max_read = max(offset + len(sig) for offset, sig, _ in expected)
        header = upload.data[: max(max_read, HEADER_READ_BYTES)]

        if len(header) == 0:
            findings.append(
                ValidationFinding(
                    check="magic_bytes",
                    severity=ValidationSeverity.HIGH,
                    message="File is empty — no signature to validate",
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )
            return findings

        matched_desc = signature_match(expected, ext, header)
        if matched_desc is not None:
            findings.append(
                ValidationFinding(
                    check="magic_bytes",
                    severity=ValidationSeverity.INFO,
                    message=f"File signature matches expected type: {matched_desc}",
                    owasp_reference=OWASP_REF,
                    passed=True,
                )
            )
        else:
            # Try to identify what the file actually is
            actual_type = self._identify(header)
            findings.append(
                ValidationFinding(
                    check="magic_bytes",
                    severity=ValidationSeverity.HIGH,
                    message=(
                        f"File signature does NOT match extension '{ext}'. "
                        f"Expected one of: {[d for _, _, d in expected]}. "
                        f"Actual type: {actual_type or 'unknown'}"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=False,
                    details=(
                        "The file's content does not match its extension. "
                        "This may indicate a file type spoofing attempt."
                    ),
                )
            )

        return findings

    def _identify(self, header: bytes) -> str | None:
        """Try to identify a file type from its header bytes."""
        for ext, sigs in self.signatures.items():
            for offset, sig, desc in sigs:
                if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
                    return f"{desc} ({ext})"
        return None
