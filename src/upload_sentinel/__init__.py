"""Upload Sentinel — Validate file uploads against the OWASP File Upload Cheat Sheet."""

from importlib.metadata import PackageNotFoundError, version

from upload_sentinel.core import UploadSentinel
from upload_sentinel.models import (
    UploadInput,
    ValidationFinding,
    ValidationResult,
    ValidationSeverity,
)
from upload_sentinel.policy import Policy

try:  # one source of truth: the version in pyproject.toml, as installed
    __version__ = version("upload-sentinel")
except PackageNotFoundError:  # pragma: no cover - running from a checkout that is not installed
    __version__ = "0+unknown"
__all__ = [
    "UploadInput",
    "UploadSentinel",
    "ValidationFinding",
    "ValidationResult",
    "ValidationSeverity",
    "Policy",
]
