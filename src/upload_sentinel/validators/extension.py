"""Extension validation — OWASP File Upload Cheat Sheet §Extension Validation.

Validates file extensions against an allowlist or blocklist, and detects
evasion techniques like double extensions and null-byte injection.

OWASP Reference:
    "Validate the file extension against a list of permitted extensions
    rather than a list of disallowed ones."
"""

from __future__ import annotations

import itertools
import re
from typing import TYPE_CHECKING

from upload_sentinel import _spec
from upload_sentinel.models import UploadInput, ValidationFinding, ValidationSeverity
from upload_sentinel.textutil import (
    ascii_lower,
    basename,
    percent_decoded_forms,
    split_ext,
    stored_forms,
    type_ext,
)
from upload_sentinel.validators.filename import listed, quoted

if TYPE_CHECKING:
    from collections.abc import Sequence

OWASP_REF = "Extension Validation"

# Common dangerous extensions that can execute server-side (spec/data/dangerous_extensions.json)
DANGEROUS_EXTENSIONS = _spec.dangerous_extensions()
# Whole file names that configure a server (.htaccess, .user.ini), whatever their extension
DANGEROUS_NAMES = _spec.dangerous_names()


def cut_at_separator(ext: str) -> str:
    """The extension up to the first ";" or ":": IIS and NTFS streams cut a name there.
    Used only where it tightens a check (blocklist, double extensions), never for the allowlist."""
    for sep in (";", ":"):
        ext = ext.split(sep, 1)[0]
    return ext


# One match per dot: the dot and what follows it up to the next ".", ";" or ":", which is
# that extension cut at a separator (cut_at_separator).
_CUT_EXTENSION = re.compile(r"\.[^.;:]*")


def dangerous_inner_extensions(name: str) -> list[str]:
    """The extensions before the final one (each cut at ";" or ":") that are on the dangerous
    list, sorted and without repeats, for a base name with NUL bytes and "%00" already removed:
    ".php" in "a.php.jpg". Found with compiled code and set operations, so a name of many
    extensions costs time in proportion to its length."""
    inner = _CUT_EXTENSION.findall(ascii_lower(name))[:-1]
    return sorted(DANGEROUS_EXTENSIONS.intersection(inner))


def _first_extensions(name: str) -> list[str]:
    """The first few extensions of ``name`` (each cut at ";" or ":"), for a message."""
    return [m.group() for m in itertools.islice(_CUT_EXTENSION.finditer(name), 21)]


def is_dangerous_name(name: str) -> bool:
    """True if the base name, trailing dots and spaces ignored, configures a server."""
    return ascii_lower(name.rstrip(". ")) in DANGEROUS_NAMES


class ExtensionValidator:
    """Validates file extensions per OWASP recommendations.

    Supports allowlist mode (recommended) and blocklist mode (weaker).
    Detects double extensions (e.g., .jpg.php) and null-byte injection
    (e.g., .php%00.jpg).
    """

    def __init__(
        self,
        allowed: Sequence[str] | None = None,
        blocked: Sequence[str] | None = None,
        check_double_extensions: bool = True,
        check_null_bytes: bool = True,
    ) -> None:
        self.allowed = {ascii_lower(e) for e in allowed} if allowed else None
        self.blocked = {ascii_lower(e) for e in (blocked or [])} | DANGEROUS_EXTENSIONS
        self.check_double_extensions = check_double_extensions
        self.check_null_bytes = check_null_bytes

    def validate(self, upload: UploadInput) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        filename = upload.filename

        # Check for null bytes in filename
        if self.check_null_bytes:
            findings.append(self._check_null_bytes(filename))

        # Clean null bytes for subsequent checks; only the base name has an extension
        clean_name = basename(filename).replace("\x00", "").replace("%00", "")

        # An application may trim, decode or clean the name before storing it: every such form
        # is judged, the name as sent first.
        forms = stored_forms(clean_name)

        # Check for double extensions
        if self.check_double_extensions:
            findings.append(self._check_double_extensions(clean_name, forms))

        # Check extension against allowlist/blocklist
        _, ext = split_ext(clean_name)  # the allowlist's; the blocklist uses type_ext

        dangerous_name = any(is_dangerous_name(form) for form in forms)
        if self.allowed is not None:
            # Allowlist mode (recommended by OWASP); the extension is compared uncut
            passed = ext in self.allowed and not dangerous_name
            findings.append(
                ValidationFinding(
                    check="extension_allowlist",
                    severity=ValidationSeverity.CRITICAL if not passed else ValidationSeverity.INFO,
                    message=(
                        f"Extension '{ext}' is allowed"
                        if passed
                        else "File name configures a server and is never allowed"
                        if dangerous_name
                        else f"Extension '{ext}' is not in the allowlist: {sorted(self.allowed)}"
                    ),
                    owasp_reference=OWASP_REF,
                    passed=passed,
                )
            )
        else:
            # Blocklist mode (weaker, but better than nothing)
            ext = type_ext(clean_name)
            blocked = next(
                (e for e in map(type_ext, forms) if cut_at_separator(e) in self.blocked), None
            )
            unreadable = not ext.isascii()  # a list of ASCII extensions cannot judge it
            passed = blocked is None and not dangerous_name and not unreadable
            findings.append(
                ValidationFinding(
                    check="extension_blocklist",
                    severity=ValidationSeverity.HIGH if not passed else ValidationSeverity.INFO,
                    message=(
                        f"Extension '{ext}' is not blocked"
                        if passed
                        else "File name configures a server (e.g. .htaccess) and is blocked"
                        if dangerous_name
                        else f"Extension '{quoted(blocked)}' is in the blocklist "
                        "(known dangerous extension)"
                        if blocked is not None
                        else "Extension has characters outside ASCII, which the blocklist "
                        "cannot judge"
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
        # In the name, or in a form a server that percent-decodes it would see.
        has_null = any(
            "\x00" in form or "%00" in form for form in (filename, *percent_decoded_forms(filename))
        )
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

    def _check_double_extensions(self, filename: str, forms: list[str]) -> ValidationFinding:
        """Detect double extensions (e.g., file.jpg.php, file.php.jpg) in any form of the name.

        Each form is split on every ``.`` (keeping empty segments); the first segment
        is the stem, the rest are extensions.
        """
        if all(form.count(".") <= 1 for form in forms):
            return ValidationFinding(
                check="double_extension",
                severity=ValidationSeverity.INFO,
                message="No double extension detected",
                owasp_reference=OWASP_REF,
                passed=True,
            )

        # Check if any non-final extension is dangerous
        dangerous_found = sorted({e for form in forms for e in dangerous_inner_extensions(form)})

        if dangerous_found:
            return ValidationFinding(
                check="double_extension",
                severity=ValidationSeverity.CRITICAL,
                message=(
                    f"Dangerous double extension detected: {quoted(filename)} "
                    f"contains {listed(dangerous_found)} before the final extension"
                ),
                owasp_reference=OWASP_REF,
                passed=False,
            )

        return ValidationFinding(
            check="double_extension",
            severity=ValidationSeverity.LOW,
            message=(
                f"Multiple extensions detected ({listed(_first_extensions(filename))}) "
                "but none are dangerous"
            ),
            owasp_reference=OWASP_REF,
            passed=True,
            details="File has multiple extensions. While not dangerous, this is unusual.",
        )
