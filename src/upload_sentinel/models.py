"""Shared data models for Upload Sentinel."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class ValidationSeverity(enum.Enum):
    """Severity levels for validation findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ValidationFinding:
    """A single finding from a validation check."""

    check: str
    severity: ValidationSeverity
    message: str
    owasp_reference: str
    passed: bool
    details: str | None = None


@dataclass
class ValidationResult:
    """Aggregated result of all validation checks on a file."""

    filename: str
    file_size: int
    findings: list[ValidationFinding] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """True if no critical or high severity findings failed."""
        return not any(
            not f.passed and f.severity in (ValidationSeverity.CRITICAL, ValidationSeverity.HIGH)
            for f in self.findings
        )

    @property
    def failed_checks(self) -> list[ValidationFinding]:
        return [f for f in self.findings if not f.passed]

    @property
    def passed_checks(self) -> list[ValidationFinding]:
        return [f for f in self.findings if f.passed]

    @property
    def score(self) -> str:
        """Compliance score as a fraction."""
        total = len(self.findings)
        passed = len(self.passed_checks)
        return f"{passed}/{total}"

    def to_dict(self, strict: bool = False) -> dict:  # type: ignore[type-arg]
        """JSON-serialisable form (shared by the CLI's --json output and the HTTP server).

        With ``strict`` the result only counts as passed if no check failed at all.
        """
        return {
            "filename": self.filename,
            "file_size": self.file_size,
            "passed": not self.failed_checks if strict else self.passed,
            "score": self.score,
            "findings": [
                {
                    "check": f.check,
                    "severity": f.severity.value,
                    "message": f.message,
                    "passed": f.passed,
                    "owasp_reference": f.owasp_reference,
                    "details": f.details,
                }
                for f in self.findings
            ],
        }
