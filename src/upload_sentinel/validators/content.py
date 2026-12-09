"""Content validation — OWASP File Upload Cheat Sheet §File Content Validation.

Performs deeper content analysis beyond magic bytes: image rewriting,
archive inspection, and embedded content detection.

OWASP Reference:
    "Images: rewrite them (e.g., through randomization), which removes embedded
    malicious content. ZIP files: not recommended, because they can hide many
    file types and attack vectors."
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from upload_sentinel.models import ValidationFinding, ValidationSeverity

OWASP_REF = "File Content Validation"

# Maximum safe decompressed size for archives (100MB default)
MAX_DECOMPRESS_SIZE = 100 * 1024 * 1024
MAX_DECOMPRESS_RATIO = 100  # Compression ratio above this is suspicious (zip bomb)
MAX_ARCHIVE_ENTRIES = 10000  # Max files in an archive


# href / xlink:href values in SVG; only in-document fragment refs ("#id") are harmless.
_SVG_HREF_RE = re.compile(r"""(?:xlink:)?href\s*=\s*["']([^"']*)["']""")


def _is_unsafe_entry(name: str) -> bool:
    """True if an archive entry name could extract outside the target directory.

    Only a ".." path *component* counts (so "a..b.txt" is fine), plus absolute
    paths and Windows drive-letter paths. Both separators are considered.
    """
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[a-zA-Z]:", normalized):
        return True
    return ".." in normalized.split("/")


class ContentValidator:
    """Validates file content for embedded threats.

    Checks for:
    - Archive bombs (zip bombs, billion laughs)
    - Embedded scripts in images (polyglot files)
    - Suspicious archive contents
    - Image rewriting capability (with Pillow)
    """

    def __init__(
        self,
        rewrite_images: bool = False,
        max_decompress_size: int = MAX_DECOMPRESS_SIZE,
        max_decompress_ratio: int = MAX_DECOMPRESS_RATIO,
    ) -> None:
        self.rewrite_images = rewrite_images
        self.max_decompress_size = max_decompress_size
        self.max_decompress_ratio = max_decompress_ratio

    def validate(self, file_path: str | Path) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        path = Path(file_path)
        ext = path.suffix.lower()

        # Archive-specific checks
        if ext in {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".war"}:
            findings.extend(self._check_archive(path))

        # Image-specific checks
        if ext in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tiff", ".tif"}:
            findings.extend(self._check_image(path))

        # SVG-specific checks (can contain JavaScript)
        if ext == ".svg":
            findings.extend(self._check_svg(path))

        # HTML-specific checks
        if ext in {".html", ".htm", ".xhtml"}:
            findings.extend(self._check_html(path))

        # General polyglot detection
        findings.extend(self._check_polyglot(path))

        return findings

    def _check_archive(self, path: Path) -> list[ValidationFinding]:
        """Check archives for zip bombs and dangerous contents."""
        findings: list[ValidationFinding] = []

        if not zipfile.is_zipfile(path):
            return findings

        try:
            with zipfile.ZipFile(path, "r") as zf:
                entries = zf.infolist()

                # Check entry count
                if len(entries) > MAX_ARCHIVE_ENTRIES:
                    findings.append(
                        ValidationFinding(
                            check="archive_entry_count",
                            severity=ValidationSeverity.HIGH,
                            message=(
                                f"Archive contains {len(entries)} entries "
                                f"(max: {MAX_ARCHIVE_ENTRIES})"
                            ),
                            owasp_reference=OWASP_REF,
                            passed=False,
                            details="Excessive file count in archives can be a DoS vector.",
                        )
                    )

                # Check for zip bomb (decompression ratio)
                compressed_size = path.stat().st_size
                total_uncompressed = sum(e.file_size for e in entries)

                if compressed_size > 0:
                    ratio = total_uncompressed / compressed_size
                    if ratio > self.max_decompress_ratio:
                        findings.append(
                            ValidationFinding(
                                check="archive_bomb",
                                severity=ValidationSeverity.CRITICAL,
                                message=(
                                    f"Possible zip bomb detected! Compression ratio: {ratio:.0f}:1 "
                                    f"(max: {self.max_decompress_ratio}:1). "
                                    f"Compressed: {compressed_size} bytes, "
                                    f"Uncompressed: {total_uncompressed} bytes"
                                ),
                                owasp_reference=OWASP_REF,
                                passed=False,
                            )
                        )
                    else:
                        findings.append(
                            ValidationFinding(
                                check="archive_bomb",
                                severity=ValidationSeverity.INFO,
                                message=(
                                    f"Archive compression ratio OK: {ratio:.1f}:1 "
                                    f"(max: {self.max_decompress_ratio}:1)"
                                ),
                                owasp_reference=OWASP_REF,
                                passed=True,
                            )
                        )

                # Check total uncompressed size
                if total_uncompressed > self.max_decompress_size:
                    findings.append(
                        ValidationFinding(
                            check="archive_size",
                            severity=ValidationSeverity.HIGH,
                            message=(
                                f"Archive uncompressed size ({total_uncompressed} bytes) "
                                f"exceeds limit ({self.max_decompress_size} bytes)"
                            ),
                            owasp_reference=OWASP_REF,
                            passed=False,
                        )
                    )

                # Check for dangerous file types in archive
                from upload_sentinel.validators.extension import DANGEROUS_EXTENSIONS

                dangerous_entries = [
                    e.filename
                    for e in entries
                    if Path(e.filename).suffix.lower() in DANGEROUS_EXTENSIONS
                ]
                if dangerous_entries:
                    findings.append(
                        ValidationFinding(
                            check="archive_dangerous_contents",
                            severity=ValidationSeverity.HIGH,
                            message=(
                                f"Archive contains files with dangerous extensions: "
                                f"{dangerous_entries[:5]}"
                                + (
                                    f" (and {len(dangerous_entries) - 5} more)"
                                    if len(dangerous_entries) > 5
                                    else ""
                                )
                            ),
                            owasp_reference=OWASP_REF,
                            passed=False,
                        )
                    )

                # Check for path traversal in archive entries
                traversal_entries = [e.filename for e in entries if _is_unsafe_entry(e.filename)]
                if traversal_entries:
                    findings.append(
                        ValidationFinding(
                            check="archive_path_traversal",
                            severity=ValidationSeverity.CRITICAL,
                            message=(
                                f"Archive contains path traversal entries: {traversal_entries[:5]}"
                            ),
                            owasp_reference=OWASP_REF,
                            passed=False,
                            details=(
                                "Zip Slip vulnerability — archive entries attempt to write "
                                "outside the target directory."
                            ),
                        )
                    )

        except zipfile.BadZipFile:
            findings.append(
                ValidationFinding(
                    check="archive_integrity",
                    severity=ValidationSeverity.HIGH,
                    message="File has a ZIP extension but is not a valid ZIP archive",
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )

        return findings

    def _check_image(self, path: Path) -> list[ValidationFinding]:
        """Check images for embedded content and optionally rewrite."""
        findings: list[ValidationFinding] = []

        try:
            with open(path, "rb") as f:
                content = f.read()

            # Check for embedded scripts/HTML in image files
            suspicious_patterns = [
                (b"<script", "JavaScript <script> tag"),
                (b"javascript:", "JavaScript URI"),
                (b"<?php", "PHP code"),
                (b"<%", "ASP/JSP code"),
                (b"<html", "HTML content"),
            ]

            for pattern, desc in suspicious_patterns:
                if (
                    pattern in content.lower()
                    if isinstance(pattern, bytes)
                    else pattern.encode() in content
                ):
                    findings.append(
                        ValidationFinding(
                            check="image_embedded_content",
                            severity=ValidationSeverity.HIGH,
                            message=f"Suspicious content detected in image: {desc}",
                            owasp_reference=OWASP_REF,
                            passed=False,
                            details=(
                                "Image file contains embedded code that could execute in "
                                "certain contexts."
                            ),
                        )
                    )

            if self.rewrite_images:
                findings.append(self._rewrite_image(path))

        except OSError as e:
            findings.append(
                ValidationFinding(
                    check="image_content",
                    severity=ValidationSeverity.MEDIUM,
                    message=f"Could not read image for content validation: {e}",
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )

        return findings

    def _rewrite_image(self, path: Path) -> ValidationFinding:
        """Rewrite an image to strip embedded content (requires Pillow)."""
        try:
            from upload_sentinel.sanitizers.image import rewrite_image

            clean = rewrite_image(path.read_bytes())
            return ValidationFinding(
                check="image_rewrite",
                severity=ValidationSeverity.INFO,
                message=f"Image re-encodes cleanly ({len(clean)} bytes after rewrite)",
                owasp_reference=OWASP_REF,
                passed=True,
                details=(
                    "Nothing is written to disk. Call "
                    "upload_sentinel.sanitizers.image.rewrite_image() on the upload to get "
                    "the clean bytes and store those instead of the original."
                ),
            )
        except ImportError:
            return ValidationFinding(
                check="image_rewrite",
                severity=ValidationSeverity.LOW,
                message=(
                    "Image rewriting requested but Pillow is not installed. Install with: pip "
                    "install upload-sentinel[image]"
                ),
                owasp_reference=OWASP_REF,
                passed=False,
            )
        except Exception as e:
            return ValidationFinding(
                check="image_rewrite",
                severity=ValidationSeverity.HIGH,
                message=f"Failed to rewrite image (may be corrupted or malicious): {e}",
                owasp_reference=OWASP_REF,
                passed=False,
            )

    def _check_svg(self, path: Path) -> list[ValidationFinding]:
        """Check SVG files for embedded JavaScript."""
        findings: list[ValidationFinding] = []

        try:
            content = path.read_text(errors="replace").lower()

            svg_threats = [
                ("<script", "Embedded <script> tag"),
                ("onload=", "onload event handler"),
                ("onerror=", "onerror event handler"),
                ("onclick=", "onclick event handler"),
                ("onmouseover=", "onmouseover event handler"),
                ("javascript:", "JavaScript URI"),
                ("data:text/html", "Embedded HTML data URI"),
            ]

            for match in _SVG_HREF_RE.finditer(content):
                target = match.group(1).strip()
                if not target.startswith("#"):
                    svg_threats.append(
                        (match.group(0), "href to external or non-fragment resource")
                    )
                    break

            for pattern, desc in svg_threats:
                if pattern in content:
                    findings.append(
                        ValidationFinding(
                            check="svg_script",
                            severity=ValidationSeverity.CRITICAL,
                            message=f"Active content in SVG: {desc}",
                            owasp_reference=OWASP_REF,
                            passed=False,
                            details=(
                                "SVGs can contain JavaScript that executes when the image is "
                                "rendered in a browser."
                            ),
                        )
                    )

        except OSError as e:
            findings.append(
                ValidationFinding(
                    check="svg_content",
                    severity=ValidationSeverity.MEDIUM,
                    message=f"Could not read SVG for content validation: {e}",
                    owasp_reference=OWASP_REF,
                    passed=False,
                )
            )

        if not findings:
            findings.append(
                ValidationFinding(
                    check="svg_script",
                    severity=ValidationSeverity.INFO,
                    message="No active content detected in SVG",
                    owasp_reference=OWASP_REF,
                    passed=True,
                )
            )

        return findings

    def _check_html(self, path: Path) -> list[ValidationFinding]:
        """Flag HTML uploads as inherently risky."""
        return [
            ValidationFinding(
                check="html_upload",
                severity=ValidationSeverity.HIGH,
                message=(
                    "HTML file upload detected — HTML files can contain active content (XSS risk)"
                ),
                owasp_reference=OWASP_REF,
                passed=False,
                details=(
                    "OWASP recommends against allowing HTML uploads unless absolutely necessary. "
                    "If required, serve them with Content-Type: text/plain or from a "
                    "separate domain."
                ),
            )
        ]

    def _check_polyglot(self, path: Path) -> list[ValidationFinding]:
        """Detect polyglot files (files valid as multiple types)."""
        findings: list[ValidationFinding] = []

        try:
            with open(path, "rb") as f:
                header = f.read(512)

            # GIFAR: file that's both a GIF and a JAR/ZIP
            if header[:3] == b"GIF" and b"PK\x03\x04" in header:
                findings.append(
                    ValidationFinding(
                        check="polyglot_detection",
                        severity=ValidationSeverity.CRITICAL,
                        message=(
                            "GIFAR polyglot detected: file is both a GIF image and a ZIP/JAR "
                            "archive"
                        ),
                        owasp_reference=OWASP_REF,
                        passed=False,
                    )
                )

        except OSError:
            pass

        return findings
