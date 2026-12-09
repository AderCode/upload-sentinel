"""YAML policy file parser for Upload Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

_SECTION_KEYS: dict[str, set[str]] = {
    "extensions": {"mode", "allowed", "blocked", "check_double_extensions", "check_null_bytes"},
    "content_types": {"allowed"},
    "file_size": {"max"},
    "filename": {"sanitize", "max_length", "allowed_chars"},
    "magic_bytes": {"enabled"},
    "content": {"check", "rewrite_images"},
}


def _check_keys(where: str, mapping: dict, allowed: set[str]) -> None:  # type: ignore[type-arg]
    """Reject unknown keys: a typo in a security policy must not silently disable a control."""
    unknown = sorted(set(mapping) - allowed, key=str)
    if unknown:
        raise ValueError(
            f"Invalid policy: unknown key(s) in {where}: {', '.join(map(str, unknown))}. "
            f"Allowed: {', '.join(sorted(allowed))}"
        )


def _section(parent: dict, name: str) -> dict:  # type: ignore[type-arg]
    """Return parent[name] as a dict; a missing or empty (null) section is {}."""
    value = parent.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"Invalid policy: '{name}' must be a mapping, got {type(value).__name__}")
    return value


@dataclass
class Policy:
    """Parsed upload validation policy.

    A policy defines which OWASP File Upload Cheat Sheet controls to enforce
    and how to configure them. Policies are defined in YAML.

    Example policy.yaml:
        version: "1"
        rules:
          extensions:
            mode: allowlist
            allowed: [".pdf", ".docx", ".png", ".jpg", ".jpeg"]
          content_types:
            allowed: ["application/pdf", "image/png", "image/jpeg"]
          file_size:
            max: "10MB"
          filename:
            sanitize: true
            max_length: 200
          magic_bytes:
            enabled: true
          content:
            check: true
            rewrite_images: false
    """

    # Extension validation
    allowed_extensions: list[str] | None = None
    blocked_extensions: list[str] | None = None
    check_double_extensions: bool = True
    check_null_bytes: bool = True

    # Content-Type validation
    allowed_content_types: list[str] | None = None

    # File size
    max_file_size: int | str | None = None

    # Filename
    sanitize_filename: bool = True
    max_filename_length: int = 255
    allowed_filename_chars: str | None = None

    # Magic bytes
    check_magic_bytes: bool = True

    # Content
    check_content: bool = True
    rewrite_images: bool = False

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        """Load a policy from a YAML file."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        with open(path) as f:
            data = yaml.safe_load(f)

        if not isinstance(data, dict):
            raise ValueError(f"Invalid policy file: expected a mapping, got {type(data).__name__}")

        return cls._from_dict(data)

    @classmethod
    def from_yaml(cls, yaml_string: str) -> Policy:
        """Parse a policy from a YAML string."""
        data = yaml.safe_load(yaml_string)
        if not isinstance(data, dict):
            raise ValueError(f"Invalid policy: expected a mapping, got {type(data).__name__}")
        return cls._from_dict(data)

    @classmethod
    def _from_dict(cls, data: dict) -> Policy:  # type: ignore[type-arg]
        """Build a Policy from a parsed YAML dict."""
        _check_keys("policy", data, {"version", "rules"})
        rules = _section(data, "rules")
        _check_keys("rules", rules, set(_SECTION_KEYS))
        policy = cls()
        sections = {name: _section(rules, name) for name in _SECTION_KEYS}
        for name, section in sections.items():
            _check_keys(f"rules.{name}", section, _SECTION_KEYS[name])

        # Extensions
        ext_rules = sections["extensions"]
        mode = ext_rules.get("mode", "allowlist")
        if mode not in ("allowlist", "blocklist"):
            raise ValueError(
                f"Invalid policy: rules.extensions.mode must be 'allowlist' or 'blocklist', "
                f"got {mode!r}"
            )
        if mode == "allowlist":
            allowed = ext_rules.get("allowed")
            if allowed:
                policy.allowed_extensions = [e if e.startswith(".") else f".{e}" for e in allowed]
        elif mode == "blocklist":
            blocked = ext_rules.get("blocked")
            if blocked:
                policy.blocked_extensions = [e if e.startswith(".") else f".{e}" for e in blocked]
        policy.check_double_extensions = ext_rules.get("check_double_extensions", True)
        policy.check_null_bytes = ext_rules.get("check_null_bytes", True)

        # Content types
        ct_rules = sections["content_types"]
        if ct_rules.get("allowed"):
            policy.allowed_content_types = ct_rules["allowed"]

        # File size
        size_rules = sections["file_size"]
        if size_rules.get("max"):
            policy.max_file_size = size_rules["max"]

        # Filename
        fn_rules = sections["filename"]
        policy.sanitize_filename = fn_rules.get("sanitize", True)
        policy.max_filename_length = fn_rules.get("max_length", 255)
        policy.allowed_filename_chars = fn_rules.get("allowed_chars")

        # Magic bytes
        mb_rules = sections["magic_bytes"]
        policy.check_magic_bytes = mb_rules.get("enabled", True)

        # Content
        content_rules = sections["content"]
        policy.check_content = content_rules.get("check", True)
        policy.rewrite_images = content_rules.get("rewrite_images", False)

        return policy

    def to_dict(self) -> dict:  # type: ignore[type-arg]
        """Serialize the policy to a dict suitable for YAML output."""
        rules: dict = {}  # type: ignore[type-arg]

        # Extensions
        ext: dict = {}  # type: ignore[type-arg]
        if self.allowed_extensions:
            ext["mode"] = "allowlist"
            ext["allowed"] = self.allowed_extensions
        elif self.blocked_extensions:
            ext["mode"] = "blocklist"
            ext["blocked"] = self.blocked_extensions
        ext["check_double_extensions"] = self.check_double_extensions
        ext["check_null_bytes"] = self.check_null_bytes
        if ext:
            rules["extensions"] = ext

        # Content types
        if self.allowed_content_types:
            rules["content_types"] = {"allowed": self.allowed_content_types}

        # File size
        if self.max_file_size:
            rules["file_size"] = {"max": self.max_file_size}

        # Filename
        rules["filename"] = {
            "sanitize": self.sanitize_filename,
            "max_length": self.max_filename_length,
        }
        if self.allowed_filename_chars:
            rules["filename"]["allowed_chars"] = self.allowed_filename_chars

        # Magic bytes
        rules["magic_bytes"] = {"enabled": self.check_magic_bytes}

        # Content
        rules["content"] = {
            "check": self.check_content,
            "rewrite_images": self.rewrite_images,
        }

        return {"version": "1", "rules": rules}

    def to_yaml(self) -> str:
        """Serialize the policy to a YAML string."""
        return yaml.dump(self.to_dict(), default_flow_style=False, sort_keys=False)
