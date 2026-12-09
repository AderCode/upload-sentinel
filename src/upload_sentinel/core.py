"""Core validation engine that orchestrates all OWASP checks."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from upload_sentinel.models import ValidationFinding, ValidationResult, ValidationSeverity
from upload_sentinel.policy import Policy
from upload_sentinel.validators.content import ContentValidator
from upload_sentinel.validators.content_type import ContentTypeValidator
from upload_sentinel.validators.extension import ExtensionValidator
from upload_sentinel.validators.file_size import FileSizeValidator
from upload_sentinel.validators.filename import FilenameValidator
from upload_sentinel.validators.magic_bytes import MagicBytesValidator

if TYPE_CHECKING:
    from collections.abc import Sequence


class UploadSentinel:
    """Main validation engine.

    Validates file uploads against OWASP File Upload Cheat Sheet controls.

    Usage:
        sentinel = UploadSentinel.from_policy("policy.yaml")
        result = sentinel.validate("uploaded_file.pdf")

        # Or configure programmatically:
        sentinel = UploadSentinel(
            allowed_extensions=[".pdf", ".docx", ".png", ".jpg"],
            max_file_size="10MB",
            check_magic_bytes=True,
            sanitize_filename=True,
        )
        result = sentinel.validate("uploaded_file.pdf")
    """

    def __init__(
        self,
        allowed_extensions: Sequence[str] | None = None,
        blocked_extensions: Sequence[str] | None = None,
        allowed_content_types: Sequence[str] | None = None,
        max_file_size: int | str | None = None,
        check_magic_bytes: bool = True,
        sanitize_filename: bool = True,
        max_filename_length: int = 255,
        allowed_filename_chars: str | None = None,
        check_double_extensions: bool = True,
        check_null_bytes: bool = True,
        check_content: bool = True,
        rewrite_images: bool = False,
    ) -> None:
        self._validators: list[
            ExtensionValidator
            | ContentTypeValidator
            | FileSizeValidator
            | FilenameValidator
            | MagicBytesValidator
            | ContentValidator
        ] = []

        # Extension validation (OWASP: Extension Validation)
        if allowed_extensions or blocked_extensions:
            self._validators.append(
                ExtensionValidator(
                    allowed=list(allowed_extensions) if allowed_extensions else None,
                    blocked=list(blocked_extensions) if blocked_extensions else None,
                    check_double_extensions=check_double_extensions,
                    check_null_bytes=check_null_bytes,
                )
            )

        # Content-Type validation (OWASP: Content-Type Validation)
        if allowed_content_types:
            self._validators.append(ContentTypeValidator(allowed=list(allowed_content_types)))

        # File size validation (OWASP: Upload and Download Limits)
        if max_file_size is not None:
            self._validators.append(FileSizeValidator(max_size=max_file_size))

        # Filename validation (OWASP: Filename Sanitization)
        if sanitize_filename:
            self._validators.append(
                FilenameValidator(
                    max_length=max_filename_length,
                    allowed_chars=allowed_filename_chars,
                )
            )

        # Magic bytes validation (OWASP: File Signature Validation)
        if check_magic_bytes:
            self._validators.append(MagicBytesValidator())

        # Content validation (OWASP: File Content Validation)
        if check_content or rewrite_images:
            self._validators.append(ContentValidator(rewrite_images=rewrite_images))

    @classmethod
    def from_policy(cls, policy_path: str | Path) -> UploadSentinel:
        """Create an UploadSentinel from a YAML policy file."""
        policy = Policy.load(policy_path)
        return cls(
            allowed_extensions=policy.allowed_extensions,
            blocked_extensions=policy.blocked_extensions,
            allowed_content_types=policy.allowed_content_types,
            max_file_size=policy.max_file_size,
            check_magic_bytes=policy.check_magic_bytes,
            sanitize_filename=policy.sanitize_filename,
            max_filename_length=policy.max_filename_length,
            allowed_filename_chars=policy.allowed_filename_chars,
            check_double_extensions=policy.check_double_extensions,
            check_null_bytes=policy.check_null_bytes,
            check_content=policy.check_content,
            rewrite_images=policy.rewrite_images,
        )

    def validate(
        self,
        file_path: str | Path,
        content_type: str | None = None,
    ) -> ValidationResult:
        """Validate a file against all configured OWASP controls.

        Args:
            file_path: Path to the file to validate.
            content_type: Optional Content-Type header value (as sent by client).

        Returns:
            ValidationResult with all findings.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        file_size = path.stat().st_size
        result = ValidationResult(filename=path.name, file_size=file_size)

        for validator in self._validators:
            if isinstance(validator, ContentTypeValidator):
                findings = validator.validate(path, content_type=content_type)
            else:
                findings = validator.validate(path)
            result.findings.extend(findings)

        return result

    def validate_bytes(
        self,
        data: bytes,
        filename: str,
        content_type: str | None = None,
    ) -> ValidationResult:
        """Validate file bytes without writing to disk.

        Args:
            data: The file content as bytes.
            filename: The original filename.
            content_type: Optional Content-Type header value.

        Returns:
            ValidationResult with all findings.
        """
        import shutil
        import tempfile

        result = ValidationResult(filename=filename, file_size=len(data))

        # The filename is untrusted. Never use it to build a filesystem path:
        # write into a private directory under a name that cannot escape it,
        # and report anything we had to neutralise as a failed finding.
        disk_name, name_findings = _safe_disk_name(filename)
        result.findings.extend(name_findings)

        tmp_dir = Path(tempfile.mkdtemp(prefix="upload-sentinel-"))
        try:
            tmp_path = tmp_dir / disk_name
            tmp_path.write_bytes(data)

            for validator in self._validators:
                if isinstance(validator, ContentTypeValidator):
                    findings = validator.validate(tmp_path, content_type=content_type)
                else:
                    findings = validator.validate(tmp_path)
                result.findings.extend(findings)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        return result


_MAX_DISK_NAME_BYTES = 200


def _safe_disk_name(filename: str) -> tuple[str, list[ValidationFinding]]:
    """Return a filesystem-safe version of an untrusted filename plus findings.

    Path separators and null bytes are neutralised so the name can't escape the
    temp directory; each is reported as a failed finding so the upload is still
    rejected. Null bytes become the literal text ``%00`` so the extension
    validator's own null-byte check also fires.
    """
    findings: list[ValidationFinding] = []

    if "/" in filename or "\\" in filename:
        findings.append(
            ValidationFinding(
                check="path_traversal",
                severity=ValidationSeverity.CRITICAL,
                message=f"Path separator in filename: {filename!r}",
                owasp_reference="Filename Sanitization",
                passed=False,
                details=(
                    "Filename contains a directory component; only the base name was validated."
                ),
            )
        )
        base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    else:
        base = filename

    base = base.replace("\x00", "%00")

    if base in ("", ".", ".."):
        base = "upload"

    if len(base.encode("utf-8")) > _MAX_DISK_NAME_BYTES:
        suffix = Path(base).suffix
        if len(suffix.encode("utf-8")) > 20:
            suffix = ""
        stem = base[: len(base) - len(suffix)] if suffix else base
        keep = _MAX_DISK_NAME_BYTES - len(suffix.encode("utf-8"))
        stem = stem.encode("utf-8")[:keep].decode("utf-8", errors="ignore")
        base = stem + suffix
        findings.append(
            ValidationFinding(
                check="filename_length",
                severity=ValidationSeverity.MEDIUM,
                message=(
                    f"Filename exceeds {_MAX_DISK_NAME_BYTES} bytes and was truncated for "
                    f"validation"
                ),
                owasp_reference="Filename Sanitization",
                passed=False,
            )
        )

    return base, findings
