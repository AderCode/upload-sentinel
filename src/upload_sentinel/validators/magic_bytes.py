"""Magic bytes validation — OWASP File Upload Cheat Sheet §File Signature Validation.

Validates that a file's content matches its claimed extension by checking
the file's magic bytes (header signature).

OWASP Reference:
    "Check the file's magic number (first few bytes) against the expected type.
    Don't rely on it alone, since it's easy to bypass."
"""

from __future__ import annotations

from pathlib import Path

from upload_sentinel.models import ValidationFinding, ValidationSeverity

OWASP_REF = "File Signature Validation"

# Magic bytes database mapping extensions to their expected file signatures.
# Format: {extension: [(offset, bytes, description), ...]}
# A file matches if ANY signature in its extension's list matches.
SIGNATURES: dict[str, list[tuple[int, bytes, str]]] = {
    # Images
    ".png": [(0, b"\x89PNG\r\n\x1a\n", "PNG image")],
    ".jpg": [(0, b"\xff\xd8\xff", "JPEG image")],
    ".jpeg": [(0, b"\xff\xd8\xff", "JPEG image")],
    ".gif": [
        (0, b"GIF87a", "GIF87a image"),
        (0, b"GIF89a", "GIF89a image"),
    ],
    ".bmp": [(0, b"BM", "BMP image")],
    ".webp": [(0, b"RIFF", "WebP image (RIFF container)")],
    ".ico": [(0, b"\x00\x00\x01\x00", "ICO icon")],
    ".tiff": [
        (0, b"II\x2a\x00", "TIFF (little-endian)"),
        (0, b"MM\x00\x2a", "TIFF (big-endian)"),
    ],
    ".tif": [
        (0, b"II\x2a\x00", "TIFF (little-endian)"),
        (0, b"MM\x00\x2a", "TIFF (big-endian)"),
    ],
    # Documents
    ".pdf": [(0, b"%PDF-", "PDF document")],
    ".doc": [(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "MS Office (OLE2)")],
    ".xls": [(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "MS Office (OLE2)")],
    ".ppt": [(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "MS Office (OLE2)")],
    ".docx": [(0, b"PK\x03\x04", "ZIP-based Office document")],
    ".xlsx": [(0, b"PK\x03\x04", "ZIP-based Office document")],
    ".pptx": [(0, b"PK\x03\x04", "ZIP-based Office document")],
    ".odt": [(0, b"PK\x03\x04", "ZIP-based OpenDocument")],
    ".ods": [(0, b"PK\x03\x04", "ZIP-based OpenDocument")],
    ".odp": [(0, b"PK\x03\x04", "ZIP-based OpenDocument")],
    # Archives
    ".zip": [(0, b"PK\x03\x04", "ZIP archive")],
    ".gz": [(0, b"\x1f\x8b", "Gzip archive")],
    ".tar": [(257, b"ustar", "TAR archive")],
    ".7z": [(0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive")],
    ".rar": [(0, b"Rar!\x1a\x07", "RAR archive")],
    # Audio
    ".mp3": [
        (0, b"ID3", "MP3 (ID3 tag)"),
        (0, b"\xff\xfb", "MP3 (MPEG frame)"),
        (0, b"\xff\xf3", "MP3 (MPEG frame)"),
        (0, b"\xff\xf2", "MP3 (MPEG frame)"),
    ],
    ".wav": [(0, b"RIFF", "WAV (RIFF container)")],
    ".flac": [(0, b"fLaC", "FLAC audio")],
    ".ogg": [(0, b"OggS", "Ogg container")],
    # Video
    ".mp4": [(4, b"ftyp", "MP4 video")],
    ".mov": [(4, b"ftyp", "QuickTime video")],
    ".avi": [(0, b"RIFF", "AVI (RIFF container)")],
    ".mkv": [(0, b"\x1a\x45\xdf\xa3", "Matroska video")],
    ".webm": [(0, b"\x1a\x45\xdf\xa3", "WebM video")],
    # Other
    ".xml": [(0, b"<?xml", "XML document")],
    ".svg": [(0, b"<?xml", "SVG (XML-based)"), (0, b"<svg", "SVG element")],
    ".wasm": [(0, b"\x00asm", "WebAssembly binary")],
}

# RIFF is a generic container; the form type at bytes 8-12 says what it holds.
RIFF_FORM_TYPES: dict[str, bytes] = {
    ".webp": b"WEBP",
    ".wav": b"WAVE",
    ".avi": b"AVI ",
}


class MagicBytesValidator:
    """Validates file signatures (magic bytes) against expected types.

    This is a defense-in-depth measure. Magic bytes alone are not sufficient
    because they can be spoofed, but they catch naive extension-only attacks.
    """

    def __init__(
        self,
        extra_signatures: dict[str, list[tuple[int, bytes, str]]] | None = None,
    ) -> None:
        self.signatures = dict(SIGNATURES)
        if extra_signatures:
            self.signatures.update(extra_signatures)

    def validate(self, file_path: str | Path) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        path = Path(file_path)
        ext = path.suffix.lower()

        if ext not in self.signatures:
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

        # Read enough bytes to check all possible signatures for this extension
        expected = self.signatures[ext]
        max_read = max(offset + len(sig) for offset, sig, _ in expected)

        try:
            with open(path, "rb") as f:
                header = f.read(max(max_read, 512))
        except OSError as e:
            findings.append(
                ValidationFinding(
                    check="magic_bytes",
                    severity=ValidationSeverity.HIGH,
                    message=f"Could not read file for signature validation: {e}",
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )
            return findings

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

        # Check if any expected signature matches
        matched = False
        matched_desc = ""
        for offset, sig, desc in expected:
            if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
                form = RIFF_FORM_TYPES.get(ext)
                if sig == b"RIFF" and form is not None and header[8:12] != form:
                    continue
                matched = True
                matched_desc = desc
                break

        if matched:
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
