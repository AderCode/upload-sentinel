"""Extension validation — OWASP File Upload Cheat Sheet §Extension Validation.

Validates file extensions against an allowlist or blocklist, and detects
evasion techniques like double extensions and null-byte injection.

OWASP Reference:
    "Validate the file extension against a list of permitted extensions
    rather than a list of disallowed ones."
"""

from __future__ import annotations

from pathlib import Path

from upload_sentinel.models import ValidationFinding, ValidationSeverity

OWASP_REF = "Extension Validation"

# Common dangerous extensions that can execute server-side
DANGEROUS_EXTENSIONS = {
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".phtml",
    ".pht",
    ".phps",
    ".asp",
    ".aspx",
    ".asa",
    ".asax",
    ".ascx",
    ".ashx",
    ".asmx",
    ".jsp",
    ".jspx",
    ".jspa",
    ".jsw",
    ".jsv",
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".scr",
    ".pif",
    ".cgi",
    ".pl",
    ".py",
    ".rb",
    ".sh",
    ".bash",
    ".svg",  # Can contain JavaScript
    ".html",
    ".htm",
    ".xhtml",  # Can contain JavaScript
    ".swf",  # Flash
    ".jar",
    ".war",
    ".vbs",
    ".vbe",
    ".wsf",
    ".wsc",
    ".wsh",
    ".ps1",
    ".psm1",
    ".psd1",  # PowerShell
    ".hta",
    ".shtml",
}


class ExtensionValidator:
    """Validates file extensions per OWASP recommendations.

    Supports allowlist mode (recommended) and blocklist mode (weaker).
    Detects double extensions (e.g., .jpg.php) and null-byte injection
    (e.g., .php%00.jpg).
    """

    def __init__(
        self,
        allowed: list[str] | None = None,
        blocked: list[str] | None = None,
        check_double_extensions: bool = True,
        check_null_bytes: bool = True,
    ) -> None:
        self.allowed = {e.lower() for e in allowed} if allowed else None
        self.blocked = {e.lower() for e in (blocked or [])} | DANGEROUS_EXTENSIONS
        self.check_double_extensions = check_double_extensions
        self.check_null_bytes = check_null_bytes

    def validate(self, file_path: str | Path) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        path = Path(file_path)
        filename = path.name

        # Check for null bytes in filename
        if self.check_null_bytes:
            findings.append(self._check_null_bytes(filename))

        # Clean null bytes for subsequent checks
        clean_name = filename.replace("\x00", "").replace("%00", "")

        # Check for double extensions
        if self.check_double_extensions:
            findings.append(self._check_double_extensions(clean_name))

        # Check extension against allowlist/blocklist
        ext = Path(clean_name).suffix.lower()

        if self.allowed is not None:
            # Allowlist mode (recommended by OWASP)
            passed = ext in self.allowed
            findings.append(
                ValidationFinding(
                    check="extension_allowlist",
                    severity=ValidationSeverity.CRITICAL if not passed else ValidationSeverity.INFO,
                    message=(
                        f"Extension '{ext}' is allowed"
                        if passed
                        else f"Extension '{ext}' is not in the allowlist: {sorted(self.allowed)}"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=passed,
                )
            )
        else:
            # Blocklist mode (weaker, but better than nothing)
            passed = ext not in self.blocked
            findings.append(
                ValidationFinding(
                    check="extension_blocklist",
                    severity=ValidationSeverity.HIGH if not passed else ValidationSeverity.INFO,
                    message=(
                        f"Extension '{ext}' is not blocked"
                        if passed
                        else f"Extension '{ext}' is in the blocklist (known dangerous extension)"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=passed,
                    details=(
                        "OWASP recommends allowlisting over blocklisting. "
                        "Consider switching to an allowlist of permitted extensions."
                        if passed
                        else None
                    ),
                )
            )

        return findings

    def _check_null_bytes(self, filename: str) -> ValidationFinding:
        """Detect null-byte injection in filenames (e.g., file.php%00.jpg)."""
        has_null = "\x00" in filename or "%00" in filename
        return ValidationFinding(
            check="null_byte_injection",
            severity=ValidationSeverity.CRITICAL if has_null else ValidationSeverity.INFO,
            message=(
                "Null byte detected in filename — possible extension bypass attempt"
                if has_null
                else "No null-byte injection detected"
            ),
            owasp_reference=OWASP_REF,
            passed=not has_null,
        )

    def _check_double_extensions(self, filename: str) -> ValidationFinding:
        """Detect double extensions (e.g., file.jpg.php, file.php.jpg)."""
        parts = filename.split(".")
        if len(parts) <= 2:
            return ValidationFinding(
                check="double_extension",
                severity=ValidationSeverity.INFO,
                message="No double extension detected",
                owasp_reference=OWASP_REF,
                passed=True,
            )

        # Check if any non-final extension is dangerous
        extensions = [f".{p.lower()}" for p in parts[1:]]
        dangerous_found = [e for e in extensions[:-1] if e in DANGEROUS_EXTENSIONS]

        if dangerous_found:
            return ValidationFinding(
                check="double_extension",
                severity=ValidationSeverity.CRITICAL,
                message=(
                    f"Dangerous double extension detected: {filename} "
                    f"contains {dangerous_found} before the final extension"
                ),
                owasp_reference=OWASP_REF,
                passed=False,
            )

        return ValidationFinding(
            check="double_extension",
            severity=ValidationSeverity.LOW,
            message=f"Multiple extensions detected ({extensions}) but none are dangerous",
            owasp_reference=OWASP_REF,
            passed=True,
            details="File has multiple extensions. While not dangerous, this is unusual.",
        )
