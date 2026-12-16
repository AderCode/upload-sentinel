"""YAML policy file parser for Upload Sentinel."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from upload_sentinel.textutil import ENV_NAME
from upload_sentinel.validators.content import (
    MAX_ARCHIVE_DEPTH,
    MAX_ARCHIVE_ENTRIES,
    MAX_DECOMPRESS_RATIO,
    MAX_DECOMPRESS_SIZE,
    MAX_IMAGE_PIXELS,
    check_limit,
    check_pixel_limit,
)
from upload_sentinel.validators.file_size import MAX_FILE_SIZE, parse_size_setting

_SECTION_KEYS: dict[str, set[str]] = {
    "extensions": {"mode", "allowed", "blocked", "check_double_extensions", "check_null_bytes"},
    "content_types": {"allowed"},
    "file_size": {"max"},
    "filename": {"check", "max_length", "allowed_chars"},
    "magic_bytes": {"enabled", "require_signature"},
    "content": {
        "check",
        "rewrite_images",
        "max_image_pixels",
        "block_active_content",
        "block_csv_formulas",
        "max_unpacked_size",
        "max_compression_ratio",
        "max_archive_entries",
        "max_archive_depth",
    },
    "malware": {
        "engine",
        "address",
        "rules_path",
        "url",
        "http",
        "command",
        "tls",
        "timeout",
        "options",
    },  # fmt: skip
}


# Keys renamed before 1.0, so an old policy gets a pointer rather than a bare "unknown key".
_RENAMED_KEYS = {"rules.filename.sanitize": "check"}


def _check_keys(where: str, mapping: dict, allowed: set[str]) -> None:  # type: ignore[type-arg]
    """Reject unknown keys: a typo in a security policy must not silently disable a control."""
    for key in mapping:
        new = _RENAMED_KEYS.get(f"{where}.{key}")
        if new is not None:
            raise ValueError(f"Invalid policy: {where}.{key} was renamed to {new}")
    unknown = sorted(set(mapping) - allowed, key=str)
    if unknown:
        raise ValueError(
            f"Invalid policy: unknown key(s) in {where}: {', '.join(map(repr, unknown))}. "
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


def _bool(section: dict, key: str, default: bool) -> bool:  # type: ignore[type-arg]
    value = section.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"Invalid policy: '{key}' must be true or false, got {value!r}")
    return value


def _str_list(section: dict, key: str, where: str) -> list[str] | None:  # type: ignore[type-arg]
    """None if the key is absent; otherwise a non-empty list of non-empty strings. A key that
    is present but empty (null) is an error: it reads like a list but would turn the check off."""
    if key not in section:
        return None
    value = section[key]
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"Invalid policy: {where} must be a non-empty list of non-empty strings")
    return value


# One extension, as split_ext produces it: ".pdf" or "pdf", nothing that could never match.
_EXTENSION = re.compile(r"\.?[A-Za-z0-9_+-]+")


def normalize_extensions(
    where: str, extensions: list[str], *, allow_empty: bool = False
) -> list[str]:
    """Each entry with a leading dot added if missing. An entry that no file's extension could
    ever equal (a pattern, a space, a second dot) is an error rather than a silent no-op. With
    allow_empty (the Python API), "" stays "" and stands for a name with no extension."""
    bad = [e for e in extensions if not (_EXTENSION.fullmatch(e) or (allow_empty and e == ""))]
    if bad:
        raise ValueError(
            f"{where}: {bad[0]!r} is not an extension; use one extension per entry, such as "
            "'.pdf' (letters, digits, '_', '+' and '-' after an optional dot)"
        )
    return [e if e.startswith(".") or not e else f".{e}" for e in extensions]


MAX_MALWARE_TIMEOUT = 86400  # one day; keeps the value inside what sockets and YARA accept


_ENGINE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_OPTION_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def _check_plugin_engine(engine: object) -> None:
    """A plugin engine is a registered name only: never an import path."""
    if not isinstance(engine, str) or not _ENGINE_NAME.fullmatch(engine):
        raise ValueError(
            "Invalid policy: rules.malware.engine must be a built-in engine (clamd, yara, icap, "
            "http, command) or the name of an installed scanner plugin (lowercase letters, "
            f"digits, '_' and '-'), got {engine!r}"
        )
    from upload_sentinel.scanners.plugins import installed_engines

    installed = installed_engines()
    if engine not in installed:
        raise ValueError(
            f"Invalid policy: rules.malware.engine {engine!r} is not a built-in engine or an "
            f"installed scanner plugin (installed plugins: {', '.join(installed) or 'none'})"
        )


def _plugin_options(options: object) -> dict[str, str | int | float | bool]:
    """Keyword arguments for a plugin's factory: identifier keys, plain scalar values."""
    if not isinstance(options, dict):
        raise ValueError("Invalid policy: rules.malware.options must be a mapping")
    for key, value in options.items():
        if not isinstance(key, str) or not _OPTION_KEY.fullmatch(key) or key == "timeout":
            raise ValueError(
                f"Invalid policy: rules.malware.options key {key!r} must be an identifier "
                "other than 'timeout' (use rules.malware.timeout)"
            )
        if type(value) not in (str, int, float, bool) or (
            type(value) is float and not math.isfinite(value)
        ):
            raise ValueError(
                f"Invalid policy: rules.malware.options.{key} must be a string, number or boolean"
            )
    return dict(options)


# Keys that belong to built-in engines; plugin engines take ``options`` instead.
_ENGINE_KEYS = {
    "address": ("clamd",),
    "rules_path": ("yara",),
    "url": ("icap", "http"),
    "http": ("http",),
    "command": ("command",),
    "tls": ("icap", "http"),
}
_REQUIRED_KEYS = {
    "yara": ("rules_path",),
    "icap": ("url",),
    "http": ("url", "http"),
    "command": ("command",),
}
_BUILTIN = ("clamd", "yara", "icap", "http", "command")
_COMMAND_KEYS = {
    "argv", "input", "clean_exit_codes", "detected_exit_codes", "signature_pattern", "pass_env",
}  # fmt: skip
_HTTP_KEYS = {
    "verdict_field", "clean_values", "detected_values", "signatures_field", "api_key_env",
    "api_key_header", "api_key_prefix", "body", "file_field",
}  # fmt: skip
_TLS_KEYS = {"ca_file", "cert_file", "key_file", "key_password_env"}
_TLS_FILES = ("ca_file", "cert_file", "key_file")


def _parse_http(http: object) -> dict:  # type: ignore[type-arg]
    """Check the ``http`` mapping; the API key itself never appears in a policy."""
    where = "Invalid policy: rules.malware.http"
    if not isinstance(http, dict):
        raise ValueError(f"{where} must be a mapping")
    _check_keys("malware.http", http, _HTTP_KEYS)
    for key in ("verdict_field", "clean_values", "detected_values"):
        if key not in http:
            raise ValueError(f"{where}.{key} is required")
    for key in _HTTP_KEYS - {"clean_values", "detected_values"}:
        if key in http and not isinstance(http[key], str):
            raise ValueError(f"{where}.{key} must be a string")
    env = http.get("api_key_env")
    if env is not None and not ENV_NAME.fullmatch(env):
        raise ValueError(f"{where}.api_key_env must be an environment variable name")
    if env is None and ({"api_key_header", "api_key_prefix"} & http.keys()):
        raise ValueError(f"{where}.api_key_header and api_key_prefix need api_key_env")
    from upload_sentinel.scanners.http_scanner import HttpScanner

    settings = {k: v for k, v in http.items() if k != "api_key_env"}
    if env is not None:
        settings["api_key"] = "checked-at-start-up"
    try:
        HttpScanner("https://parse.invalid/", **settings)  # checks every setting's value
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{where}: {exc}") from exc
    return dict(http)


def _parse_tls(tls: object, url: str) -> dict:  # type: ignore[type-arg]
    """Check the ``tls`` mapping; files are loaded, and the key password read, only at start-up."""
    where = "Invalid policy: rules.malware.tls"
    if not isinstance(tls, dict):
        raise ValueError(f"{where} must be a mapping")
    _check_keys("malware.tls", tls, _TLS_KEYS)
    for key, value in tls.items():
        if not isinstance(value, str) or not value:
            raise ValueError(f"{where}.{key} must be a non-empty string")
    if not url.startswith(("icaps://", "https://")):
        raise ValueError(f"{where} needs an icaps:// or https:// url; a plain url would ignore it")
    if "cert_file" not in tls and ({"key_file", "key_password_env"} & tls.keys()):
        raise ValueError(f"{where}.key_file and key_password_env need cert_file")
    env = tls.get("key_password_env")
    if env is not None and not ENV_NAME.fullmatch(env):
        raise ValueError(f"{where}.key_password_env must be an environment variable name")
    return dict(tls)


def _parse_command(command: object) -> dict:  # type: ignore[type-arg]
    """Check the ``command`` mapping. The program is looked up on PATH only at start-up."""
    where = "Invalid policy: rules.malware.command"
    if not isinstance(command, dict):
        raise ValueError(f"{where} must be a mapping")
    _check_keys("malware.command", command, _COMMAND_KEYS)
    if "argv" not in command:
        raise ValueError(f"{where}.argv is required")
    from upload_sentinel.scanners.command import check_command_settings, check_pass_env

    try:
        check_pass_env(command.get("pass_env", []))
        check_command_settings(
            command["argv"],
            command.get("input", "stdin"),
            command.get("clean_exit_codes", [0]),
            command.get("detected_exit_codes", [1]),
            command.get("signature_pattern"),
        )
    except ValueError as exc:
        raise ValueError(f"{where}: {exc}") from exc
    return {k: list(v) if isinstance(v, list) else v for k, v in command.items()}


def _parse_malware(mal: dict, policy: Policy) -> None:  # type: ignore[type-arg]
    engine = mal.get("engine")
    builtin = engine in _BUILTIN
    if not builtin:
        _check_plugin_engine(engine)
    forbidden = [key for key, owners in _ENGINE_KEYS.items() if engine not in owners]
    if builtin:
        forbidden.append("options")
    for other in forbidden:
        if other in mal:
            raise ValueError(
                f"Invalid policy: rules.malware.{other} is not valid with engine: {engine}"
            )
    for key in ("address", "rules_path", "url"):
        value = mal.get(key)
        if key in mal and (not isinstance(value, str) or not value):
            raise ValueError(f"Invalid policy: rules.malware.{key} must be a non-empty string")
    for required in _REQUIRED_KEYS.get(engine, ()):  # type: ignore[arg-type]
        if required not in mal:
            raise ValueError(
                f"Invalid policy: rules.malware.{required} is required with engine: {engine}"
            )
    if engine in ("icap", "http"):
        from upload_sentinel.scanners.http_scanner import parse_http_url
        from upload_sentinel.scanners.icap import parse_icap_url

        try:
            (parse_icap_url if engine == "icap" else parse_http_url)(mal["url"])
        except ValueError as exc:
            raise ValueError(f"Invalid policy: rules.malware.url: {exc}") from exc
    if engine == "http":
        policy.malware_http = _parse_http(mal["http"])
    if "tls" in mal:
        policy.malware_tls = _parse_tls(mal["tls"], mal["url"])
    if engine == "command":
        policy.malware_command = _parse_command(mal["command"])
    address = mal.get("address")
    if isinstance(address, str) and address != address.strip():
        raise ValueError("Invalid policy: rules.malware.address has leading or trailing whitespace")
    timeout = mal.get("timeout")
    if "timeout" in mal and (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0 < timeout <= MAX_MALWARE_TIMEOUT
    ):
        raise ValueError(
            f"Invalid policy: rules.malware.timeout must be a number of seconds "
            f"greater than zero and at most {MAX_MALWARE_TIMEOUT}"
        )
    policy.malware_engine = engine
    policy.malware_address = mal.get("address")
    policy.malware_rules_path = mal.get("rules_path")
    policy.malware_url = mal.get("url")
    policy.malware_timeout = timeout
    if "options" in mal:
        policy.malware_options = _plugin_options(mal["options"])


class _UniqueKeyLoader(yaml.SafeLoader):
    """A safe loader that refuses a key repeated in one mapping: YAML would keep the last one
    silently, so a policy could say two things and mean the second."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                repeated = key in seen
            except TypeError:  # an unhashable key: the base loader reports it
                break
            if repeated:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        mapping: dict[Any, Any] = super().construct_mapping(node, deep=deep)
        return mapping


# Numbers as a reader of any YAML version reads them the same way. YAML 1.1 also takes octal
# (010 is 8), hex, binary, base 60 (1:00:00 is 3600) and underscores, which a reader can mistake.
_PLAIN_INT = re.compile(r"[-+]?(?:0|[1-9][0-9]*)")
_PLAIN_FLOAT = re.compile(
    r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)"
)


def _plain_number(plain: re.Pattern[str], base: Any) -> Any:
    def construct(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> Any:
        text = node.value
        if not isinstance(text, str) or not plain.fullmatch(text):
            shown = text if len(text) <= 40 else text[:40] + "..."
            read = f" (YAML 1.1 reads it as {base(loader, node)!r})" if len(text) <= 40 else ""
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"{shown} is not a plain decimal number{read}. Write numbers as plain decimals, "
                'such as 10, and sizes as bytes or a quoted string, such as "10MB"',
                node.start_mark,
            )
        return base(loader, node)

    return construct


_UniqueKeyLoader.add_constructor(
    "tag:yaml.org,2002:int", _plain_number(_PLAIN_INT, yaml.SafeLoader.construct_yaml_int)
)
_UniqueKeyLoader.add_constructor(
    "tag:yaml.org,2002:float", _plain_number(_PLAIN_FLOAT, yaml.SafeLoader.construct_yaml_float)
)


def _load_yaml(text: str, what: str) -> Any:
    """Parse YAML safely; a syntax error or a duplicate key is a clean ValueError."""
    try:
        # _UniqueKeyLoader subclasses yaml.SafeLoader, so no Python object can be built
        # (tests/test_policy_parse_errors.py checks this).
        return yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506  # nosec B506
    except yaml.YAMLError as exc:
        raise ValueError(f"{what}: {exc}") from exc
    except RecursionError:
        # PyYAML recurses once per nesting level; no real policy comes close to the limit.
        raise ValueError(f"{what}: the document is nested too deeply") from None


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
            check: true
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
    max_file_size: int | str = MAX_FILE_SIZE

    # Filename
    check_filename: bool = True
    max_filename_length: int = 255
    allowed_filename_chars: str | None = None

    # Magic bytes
    check_magic_bytes: bool = True
    require_signature: bool = False

    # Content
    check_content: bool = True
    rewrite_images: bool = False
    max_image_pixels: int = MAX_IMAGE_PIXELS
    block_active_content: bool = False
    block_csv_formulas: bool = False
    max_unpacked_size: int | str = MAX_DECOMPRESS_SIZE
    max_compression_ratio: int = MAX_DECOMPRESS_RATIO
    max_archive_entries: int = MAX_ARCHIVE_ENTRIES
    max_archive_depth: int = MAX_ARCHIVE_DEPTH

    # Malware scanning (opt-in: no engine means no scan)
    malware_engine: str | None = None  # "clamd", "yara", "icap" or an installed plugin's name
    malware_address: str | None = None  # clamd
    malware_rules_path: str | None = None  # yara
    malware_url: str | None = None  # icap, http
    malware_command: dict | None = None  # type: ignore[type-arg]  # command: argv and verdict codes
    malware_http: dict | None = None  # type: ignore[type-arg]  # http: verdict mapping, key env
    malware_tls: dict | None = None  # type: ignore[type-arg]  # icap, http: CA, client cert
    malware_timeout: float | None = None
    malware_options: dict[str, str | int | float | bool] | None = None  # plugin engines

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        """Load a policy from a YAML file."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        with open(path) as f:
            data = _load_yaml(f.read(), f"Invalid policy file {path}")

        if not isinstance(data, dict):
            raise ValueError(f"Invalid policy file: expected a mapping, got {type(data).__name__}")

        policy = cls._from_dict(data)
        if policy.malware_rules_path is not None:
            policy.malware_rules_path = str(path.resolve().parent / policy.malware_rules_path)
        for key in _TLS_FILES:
            if policy.malware_tls is not None and key in policy.malware_tls:
                policy.malware_tls[key] = str(path.resolve().parent / policy.malware_tls[key])
        return policy

    @classmethod
    def from_yaml(cls, yaml_string: str) -> Policy:
        """Parse a policy from a YAML string."""
        data = _load_yaml(yaml_string, "Invalid policy")
        if not isinstance(data, dict):
            raise ValueError(f"Invalid policy: expected a mapping, got {type(data).__name__}")
        return cls._from_dict(data)

    @classmethod
    def _from_dict(cls, data: dict) -> Policy:  # type: ignore[type-arg]
        """Build a Policy from a parsed YAML dict, rejecting anything the schema forbids.

        spec/policy.schema.json is the language-neutral definition of what is valid;
        every check here mirrors it so typos and wrong types fail loudly instead of
        silently disabling a control.
        """
        _check_keys("policy", data, {"version", "rules"})
        if "version" in data and data["version"] != "1":
            raise ValueError(
                f'Invalid policy: version must be the string "1", got {data["version"]!r}'
            )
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
        other = "blocked" if mode == "allowlist" else "allowed"
        if other in ext_rules:
            raise ValueError(
                f"Invalid policy: rules.extensions.{other} is not valid with mode: {mode}"
            )
        key = "allowed" if mode == "allowlist" else "blocked"
        listed = _str_list(ext_rules, key, f"rules.extensions.{key}")
        if "mode" in ext_rules and listed is None:
            # Reads like protection but names nothing; leave mode out for the built-in list.
            raise ValueError(
                f"Invalid policy: rules.extensions.mode: {mode} needs rules.extensions.{key}; "
                "leave mode out to use only the built-in list of dangerous extensions"
            )
        if listed:
            normalized = normalize_extensions(f"Invalid policy: rules.extensions.{key}", listed)
            if mode == "allowlist":
                policy.allowed_extensions = normalized
            else:
                policy.blocked_extensions = normalized
        policy.check_double_extensions = _bool(ext_rules, "check_double_extensions", True)
        policy.check_null_bytes = _bool(ext_rules, "check_null_bytes", True)

        # Content types
        policy.allowed_content_types = _str_list(
            sections["content_types"], "allowed", "rules.content_types.allowed"
        )

        # File size
        size = sections["file_size"].get("max")
        if size is not None:
            if isinstance(size, bool) or not isinstance(size, (int, str)):
                raise ValueError("Invalid policy: rules.file_size.max must be an integer or string")
            parse_size_setting(size, "Invalid policy: rules.file_size.max")
            policy.max_file_size = size

        # Filename
        fn_rules = sections["filename"]
        policy.check_filename = _bool(fn_rules, "check", True)
        max_length = fn_rules.get("max_length", 255)
        if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 1:
            raise ValueError("Invalid policy: rules.filename.max_length must be an integer >= 1")
        policy.max_filename_length = max_length
        chars = fn_rules.get("allowed_chars")
        if chars is not None and (not isinstance(chars, str) or not chars):
            raise ValueError(
                "Invalid policy: rules.filename.allowed_chars must be a non-empty string"
            )
        policy.allowed_filename_chars = chars

        # Magic bytes
        policy.check_magic_bytes = _bool(sections["magic_bytes"], "enabled", True)
        policy.require_signature = _bool(sections["magic_bytes"], "require_signature", False)
        if policy.require_signature and not policy.check_magic_bytes:
            raise ValueError(
                "Invalid policy: rules.magic_bytes.require_signature needs "
                "rules.magic_bytes.enabled"
            )

        # Content
        policy.check_content = _bool(sections["content"], "check", True)
        policy.rewrite_images = _bool(sections["content"], "rewrite_images", False)
        policy.block_active_content = _bool(sections["content"], "block_active_content", False)
        content = sections["content"]
        if content.get("max_unpacked_size") is not None:
            size = content["max_unpacked_size"]
            if isinstance(size, bool) or not isinstance(size, (int, str)):
                raise ValueError(
                    "Invalid policy: rules.content.max_unpacked_size must be an integer or string"
                )
            parse_size_setting(size, "Invalid policy: rules.content.max_unpacked_size")
            policy.max_unpacked_size = size
        for key in ("max_compression_ratio", "max_archive_entries", "max_archive_depth"):
            if content.get(key) is not None:
                try:
                    setattr(policy, key, check_limit(key, content[key]))
                except ValueError as exc:
                    raise ValueError(f"Invalid policy: rules.content.{exc}") from None
        policy.block_csv_formulas = _bool(sections["content"], "block_csv_formulas", False)
        if policy.block_csv_formulas and not policy.check_content:
            raise ValueError(
                "Invalid policy: rules.content.block_csv_formulas needs rules.content.check"
            )
        if policy.block_active_content and not policy.check_content:
            raise ValueError(
                "Invalid policy: rules.content.block_active_content needs rules.content.check"
            )
        if "max_image_pixels" in sections["content"]:
            try:
                policy.max_image_pixels = check_pixel_limit(sections["content"]["max_image_pixels"])
            except ValueError as exc:
                raise ValueError(f"Invalid policy: rules.content.{exc}") from exc

        # Malware (a null section means off; a mapping must name an engine)
        mal = sections["malware"]
        if rules.get("malware") is not None:
            _parse_malware(mal, policy)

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
        rules["file_size"] = {"max": self.max_file_size}

        # Filename
        rules["filename"] = {
            "check": self.check_filename,
            "max_length": self.max_filename_length,
        }
        if self.allowed_filename_chars:
            rules["filename"]["allowed_chars"] = self.allowed_filename_chars

        # Magic bytes
        rules["magic_bytes"] = {
            "enabled": self.check_magic_bytes,
            "require_signature": self.require_signature,
        }

        # Content
        rules["content"] = {
            "check": self.check_content,
            "rewrite_images": self.rewrite_images,
            "max_image_pixels": self.max_image_pixels,
            "block_active_content": self.block_active_content,
            "block_csv_formulas": self.block_csv_formulas,
            "max_unpacked_size": self.max_unpacked_size,
            "max_compression_ratio": self.max_compression_ratio,
            "max_archive_entries": self.max_archive_entries,
            "max_archive_depth": self.max_archive_depth,
        }

        # Malware
        if self.malware_engine is not None:
            malware: dict = {"engine": self.malware_engine}  # type: ignore[type-arg]
            if self.malware_address is not None:
                malware["address"] = self.malware_address
            if self.malware_rules_path is not None:
                malware["rules_path"] = self.malware_rules_path
            if self.malware_url is not None:
                malware["url"] = self.malware_url
            if self.malware_http is not None:
                malware["http"] = dict(self.malware_http)
            if self.malware_command is not None:
                malware["command"] = dict(self.malware_command)
            if self.malware_tls is not None:
                malware["tls"] = dict(self.malware_tls)
            if self.malware_timeout is not None:
                malware["timeout"] = self.malware_timeout
            if self.malware_options is not None:
                malware["options"] = dict(self.malware_options)
            rules["malware"] = malware

        return {"version": "1", "rules": rules}

    def to_yaml(self) -> str:
        """Serialize the policy to a YAML string."""
        return yaml.dump(self.to_dict(), default_flow_style=False, sort_keys=False)
