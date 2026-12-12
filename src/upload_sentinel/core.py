"""Core validation engine that orchestrates all OWASP checks."""

from __future__ import annotations

import dataclasses
import hashlib
import sys
import threading
from collections import OrderedDict
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from upload_sentinel.models import UploadInput, ValidationFinding, ValidationResult
from upload_sentinel.policy import Policy, normalize_extensions
from upload_sentinel.validators.content import (
    MAX_ARCHIVE_DEPTH,
    MAX_ARCHIVE_ENTRIES,
    MAX_DECOMPRESS_RATIO,
    MAX_DECOMPRESS_SIZE,
    MAX_IMAGE_PIXELS,
    ContentValidator,
)
from upload_sentinel.validators.content_type import ContentTypeValidator
from upload_sentinel.validators.extension import ExtensionValidator
from upload_sentinel.validators.file_size import MAX_FILE_SIZE, FileSizeValidator, parse_size
from upload_sentinel.validators.filename import FilenameValidator
from upload_sentinel.validators.magic_bytes import MagicBytesValidator
from upload_sentinel.validators.malware import MalwareValidator, Scanner

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


# Memory bounds for the result cache (see _ResultCache).
CACHE_MAX_BYTES_PER_RESULT = 64 * 1024
CACHE_MAX_BYTES_TOTAL = 32 * 1024 * 1024
# The key (32 bytes), its tuple and the ordered dict's node, per stored result.
_ENTRY_OVERHEAD = sys.getsizeof(b"\0" * 32) + sys.getsizeof((None, 0)) + 104


class _Validator(Protocol):
    def validate(self, upload: UploadInput) -> list[ValidationFinding]: ...


class _Background:
    """Runs ``fn(arg)`` on a daemon thread; ``wait()`` returns its result or raises its error."""

    def __init__(self, fn: Callable[[UploadInput], list[ValidationFinding]], arg: UploadInput):
        self._result: list[ValidationFinding] = []
        self._error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, args=(fn, arg), daemon=True)
        self._thread.start()

    def _run(self, fn: Callable[[UploadInput], list[ValidationFinding]], arg: UploadInput) -> None:
        try:
            self._result = fn(arg)
        except BaseException as exc:  # noqa: BLE001 - handed to the caller in wait()
            self._error = exc

    def wait(self) -> list[ValidationFinding]:
        self._thread.join()
        if self._error is not None:
            raise self._error
        return self._result


class _ResultCache:
    """A bounded, thread-safe map from an upload's key to its local findings (oldest dropped
    first). Findings are copied in and out, so callers cannot change what is stored.

    Bounded by count and by memory: a result whose text is over ``CACHE_MAX_BYTES_PER_RESULT``
    is not stored (messages can quote long names), and the oldest results are dropped while
    the total is over ``CACHE_MAX_BYTES_TOTAL``.
    """

    def __init__(self, size: int) -> None:
        self._size = size
        self._entries: OrderedDict[bytes, tuple[list[ValidationFinding], int]] = OrderedDict()
        self._lock = threading.Lock()
        self.stored_bytes = 0

    def __len__(self) -> int:
        return len(self._entries)

    @staticmethod
    def key(upload: UploadInput) -> bytes:
        h = hashlib.sha256()
        for part in (
            upload.filename.encode("utf-8", "surrogatepass"),
            (upload.content_type or "").encode("utf-8", "surrogatepass"),
        ):
            h.update(len(part).to_bytes(8, "little"))
            h.update(part)
        h.update(b"\x01" if upload.content_type is None else b"\x00")
        h.update(upload.data)
        return h.digest()

    @staticmethod
    def _cost(findings: list[ValidationFinding]) -> int:
        """Bytes the stored copy really holds, as ``sys.getsizeof`` counts them (a string of
        non-ASCII text takes 2 or 4 bytes a character), plus the entry's own overhead. Strings
        shared with other results are counted again, which only errs on the safe side."""
        size = _ENTRY_OVERHEAD + sys.getsizeof(findings)
        for f in findings:
            size += sys.getsizeof(f) + sys.getsizeof(vars(f))
            size += sum(sys.getsizeof(t) for t in (f.check, f.message, f.owasp_reference))
            size += sys.getsizeof(f.details) if f.details is not None else 0
        return size

    def get(self, key: bytes) -> list[ValidationFinding] | None:
        with self._lock:
            found = self._entries.get(key)
            if found is None:
                return None
            self._entries.move_to_end(key)
        return [dataclasses.replace(f) for f in found[0]]

    def put(self, key: bytes, findings: list[ValidationFinding]) -> None:
        cost = self._cost(findings)
        if cost > CACHE_MAX_BYTES_PER_RESULT:
            return
        stored = [dataclasses.replace(f) for f in findings]
        with self._lock:
            old = self._entries.pop(key, None)
            if old is not None:
                self.stored_bytes -= old[1]
            self._entries[key] = (stored, cost)
            self.stored_bytes += cost
            while len(self._entries) > self._size or self.stored_bytes > CACHE_MAX_BYTES_TOTAL:
                _, (_, dropped) = self._entries.popitem(last=False)
                self.stored_bytes -= dropped


def _scanner_from_policy(policy: Policy) -> Scanner | None:
    """Build the engine a policy names. Configuration problems (a broken YARA rule set, a plugin
    that is missing or cannot be created) raise ValueError here, at start-up."""
    if policy.malware_engine is None:
        return None
    from upload_sentinel.scanners import ClamdScanner, IcapScanner, YaraScanner, plugins

    if policy.malware_engine not in plugins.BUILTIN_ENGINES:
        return plugins.build_plugin_scanner(
            policy.malware_engine, policy.malware_options or {}, policy.malware_timeout
        )
    plugins.check_no_shadowing()
    options: dict[str, object] = {}
    if policy.malware_timeout is not None:
        options["timeout"] = policy.malware_timeout
    if policy.malware_engine == "yara":
        return YaraScanner(policy.malware_rules_path, **options)  # type: ignore[arg-type]
    if policy.malware_engine == "icap":
        tls = _tls_settings(policy)
        return IcapScanner(policy.malware_url, **tls, **options)  # type: ignore[arg-type]
    if policy.malware_engine == "http":
        return _http_scanner(policy, options)
    if policy.malware_engine == "command":
        return _command_scanner(policy, options)
    if policy.malware_address is not None:
        options["address"] = policy.malware_address
    return ClamdScanner(**options)  # type: ignore[arg-type]


def _required_env(setting: str, name: str) -> str:
    """The value of the environment variable a policy setting names; unset or empty stops
    start-up. The value itself is never written in a policy."""
    import os

    value = os.environ.get(name, "")
    if not value:
        raise ValueError(f"rules.malware.{setting}: environment variable {name} is not set")
    return value


def _tls_settings(policy: Policy) -> dict[str, str]:
    """The ``tls`` mapping as keyword arguments, with the key password read from the environment."""
    settings = dict(policy.malware_tls or {})
    env = settings.pop("key_password_env", None)
    if env is not None:
        settings["key_password"] = _required_env("tls.key_password_env", env)
    return settings


def _http_scanner(policy: Policy, options: dict[str, object]) -> Scanner:
    """Build the HTTP engine, reading its API key from the environment variable the policy names."""
    from upload_sentinel.scanners import HttpScanner

    settings = dict(policy.malware_http or {})
    env = settings.pop("api_key_env", None)
    if env is not None:
        settings["api_key"] = _required_env("http.api_key_env", env)
    settings.update(_tls_settings(policy))
    return HttpScanner(policy.malware_url, **settings, **options)  # type: ignore[arg-type]


ALLOW_COMMAND = "UPLOAD_SENTINEL_ALLOW_COMMAND"


def _command_scanner(policy: Policy, options: dict[str, object]) -> Scanner:
    """Build the command engine, only when the operator has also allowed it outside the policy.

    A policy is data; on its own it must never be able to start a program. The environment
    variable is the operator's separate, explicit consent.
    """
    import os

    from upload_sentinel.scanners import CommandScanner

    if os.environ.get(ALLOW_COMMAND) != "1":
        raise ValueError(
            f"rules.malware.engine: command runs a program, so it also needs {ALLOW_COMMAND}=1 "
            "in the environment; it is not set"
        )
    return CommandScanner(**(policy.malware_command or {}), **options)  # type: ignore[arg-type]


def _option_list(name: str, value: Sequence[str] | None) -> list[str] | None:
    """None turns the list off; anything else must be a non-empty list of strings (extensions
    checked and given their dot). An empty list is refused rather than read as "off", and so is
    a bare string, which would otherwise be read one character at a time."""
    if value is None:
        return None
    if isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be a list of strings, not a single {type(value).__name__}")
    entries = list(value)
    if not entries or not all(isinstance(e, str) for e in entries):
        raise ValueError(f"{name} must be a non-empty list of strings, or None")
    if name.endswith("_extensions"):
        return normalize_extensions(name, entries, allow_empty=True)
    if "" in entries:
        raise ValueError(f"{name} must not hold an empty string")
    return entries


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
            check_filename=True,
        )
        result = sentinel.validate("uploaded_file.pdf")
    """

    def __init__(
        self,
        *,
        allowed_extensions: Sequence[str] | None = None,
        blocked_extensions: Sequence[str] | None = None,
        allowed_content_types: Sequence[str] | None = None,
        max_file_size: int | str = MAX_FILE_SIZE,
        check_magic_bytes: bool = True,
        require_signature: bool = False,
        check_filename: bool = True,
        max_filename_length: int = 255,
        allowed_filename_chars: str | None = None,
        check_double_extensions: bool = True,
        check_null_bytes: bool = True,
        check_content: bool = True,
        rewrite_images: bool = False,
        max_image_pixels: int = MAX_IMAGE_PIXELS,
        block_active_content: bool = False,
        block_csv_formulas: bool = False,
        max_unpacked_size: int | str = MAX_DECOMPRESS_SIZE,
        max_compression_ratio: int = MAX_DECOMPRESS_RATIO,
        max_archive_entries: int = MAX_ARCHIVE_ENTRIES,
        max_archive_depth: int = MAX_ARCHIVE_DEPTH,
        scanner: Scanner | None = None,
        cache_size: int = 0,
    ) -> None:
        if type(cache_size) is not int or cache_size < 0:
            raise ValueError("cache_size must be a whole number of results, 0 or more")
        self._cache = _ResultCache(cache_size) if cache_size else None
        self._validators: list[
            ExtensionValidator
            | ContentTypeValidator
            | FileSizeValidator
            | FilenameValidator
            | MagicBytesValidator
            | ContentValidator
            | MalwareValidator
        ] = []

        # Extension validation (OWASP: Extension Validation). Always on: without an allowlist,
        # the built-in dangerous list (plus any blocked_extensions) is the blocklist.
        allowed = _option_list("allowed_extensions", allowed_extensions)
        blocked = _option_list("blocked_extensions", blocked_extensions)
        content_types = _option_list("allowed_content_types", allowed_content_types)
        self._validators.append(
            ExtensionValidator(
                allowed=allowed,
                blocked=blocked,
                check_double_extensions=check_double_extensions,
                check_null_bytes=check_null_bytes,
            )
        )

        # Content-Type validation (OWASP: Content-Type Validation)
        if content_types:
            self._validators.append(ContentTypeValidator(allowed=content_types))

        # File size validation (OWASP: Upload and Download Limits). Always on: 10 MB by default.
        if max_file_size is None:
            raise ValueError(
                "max_file_size cannot be None: the size check is always on; "
                "pass a larger limit to accept bigger files"
            )
        self._inspect_limit = parse_size(max_file_size)
        self._validators.append(FileSizeValidator(max_size=max_file_size))

        # Filename validation (OWASP: Filename Safety)
        if check_filename:
            self._validators.append(
                FilenameValidator(
                    max_length=max_filename_length,
                    allowed_chars=allowed_filename_chars,
                )
            )

        # Magic bytes validation (OWASP: File Signature Validation)
        if require_signature and not check_magic_bytes:
            raise ValueError("require_signature needs check_magic_bytes on")
        if check_magic_bytes:
            self._validators.append(MagicBytesValidator(require_signature=require_signature))

        # Content validation (OWASP: File Content Validation)
        unpacked = parse_size(max_unpacked_size)
        if unpacked < 1:
            raise ValueError("max_unpacked_size must be at least 1 byte")
        if block_active_content and not check_content:
            raise ValueError("block_active_content needs check_content on")
        if block_csv_formulas and not check_content:
            raise ValueError("block_csv_formulas needs check_content on")
        if check_content or rewrite_images:
            self._validators.append(
                ContentValidator(
                    rewrite_images=rewrite_images,
                    max_image_pixels=max_image_pixels,
                    block_active_content=block_active_content,
                    block_csv_formulas=block_csv_formulas,
                    max_decompress_size=unpacked,
                    max_decompress_ratio=max_compression_ratio,
                    max_archive_entries=max_archive_entries,
                    max_archive_depth=max_archive_depth,
                )
            )

        # Malware scanning (opt-in: only when an engine is supplied; always last)
        if scanner is not None:
            self._validators.append(MalwareValidator(scanner))

    @classmethod
    def from_policy(
        cls, policy_path: str | Path | Policy, *, cache_size: int = 0
    ) -> UploadSentinel:
        """Create an UploadSentinel from a YAML policy file (or an already-parsed Policy)."""
        policy = policy_path if isinstance(policy_path, Policy) else Policy.load(policy_path)
        return cls(
            scanner=_scanner_from_policy(policy),
            cache_size=cache_size,
            allowed_extensions=policy.allowed_extensions,
            blocked_extensions=policy.blocked_extensions,
            allowed_content_types=policy.allowed_content_types,
            max_file_size=policy.max_file_size,
            check_magic_bytes=policy.check_magic_bytes,
            require_signature=policy.require_signature,
            check_filename=policy.check_filename,
            max_filename_length=policy.max_filename_length,
            allowed_filename_chars=policy.allowed_filename_chars,
            check_double_extensions=policy.check_double_extensions,
            check_null_bytes=policy.check_null_bytes,
            check_content=policy.check_content,
            rewrite_images=policy.rewrite_images,
            max_image_pixels=policy.max_image_pixels,
            block_active_content=policy.block_active_content,
            block_csv_formulas=policy.block_csv_formulas,
            max_unpacked_size=policy.max_unpacked_size,
            max_compression_ratio=policy.max_compression_ratio,
            max_archive_entries=policy.max_archive_entries,
            max_archive_depth=policy.max_archive_depth,
        )

    def validate(
        self,
        file_path: str | Path,
        content_type: str | None = None,
    ) -> ValidationResult:
        """Validate a file on disk against all configured OWASP controls.

        The file's name is used as the filename. At most ``max_file_size`` bytes are
        loaded (10 MB by default); a larger file fails the size check and its content
        is reported as not inspected instead of being read into memory.

        Args:
            file_path: Path to the file to validate.
            content_type: Optional Content-Type header value (as sent by client).

        Returns:
            ValidationResult with all findings.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        return self.validate_upload(UploadInput.from_path(path, content_type, self._inspect_limit))

    def validate_bytes(
        self,
        data: bytes,
        filename: str,
        content_type: str | None = None,
    ) -> ValidationResult:
        """Validate file bytes held in memory. Nothing is written to disk.

        Args:
            data: The file content as bytes.
            filename: The original, untrusted filename (used verbatim, never as a path).
            content_type: Optional Content-Type header value.

        Returns:
            ValidationResult with all findings.
        """
        return self.validate_upload(
            UploadInput(filename=filename, data=data, content_type=content_type)
        )

    def validate_upload(self, upload: UploadInput) -> ValidationResult:
        """Validate a prepared :class:`UploadInput` (the primitive the other methods build on).

        A built-in malware scanner mostly waits on another program or service, so it starts
        first, on its own thread, and the other checks run meanwhile; its findings still come
        last. Other scanners run in order on the calling thread, which they may rely on.

        With ``cache_size``, the other checks' findings for an upload seen before (same bytes,
        name and content type) are reused. The malware scan always runs, since signatures
        change.
        """
        if upload.size < len(upload.data):  # never judge the size by a smaller number
            upload = dataclasses.replace(upload, size=len(upload.data))
        if upload.size > self._inspect_limit and not upload.truncated:
            # Over the size limit the upload fails anyway: like a cut-off file, its content is
            # neither inspected nor sent to a scanner (both fail closed), so it costs no more
            # than a file at the limit.
            upload = dataclasses.replace(upload, data=upload.data[: self._inspect_limit])
        result = ValidationResult(filename=upload.filename, file_size=upload.size)
        validators = self._validators
        malware = (
            validators[-1] if validators and isinstance(validators[-1], MalwareValidator) else None
        )
        local = validators[:-1] if malware is not None else validators
        overlap = (
            malware is not None
            and len(validators) > 1
            and type(malware.scanner).__module__.startswith("upload_sentinel.scanners.")
        )
        scan = _Background(malware.validate, upload) if overlap and malware is not None else None
        try:
            result.findings.extend(self._local_findings(local, upload))
        finally:
            malware_findings = scan.wait() if scan is not None else None
        if malware is not None:
            if malware_findings is None:
                malware_findings = malware.validate(upload)
            result.findings.extend(malware_findings)
        return result

    def _local_findings(
        self, validators: Sequence[_Validator], upload: UploadInput
    ) -> list[ValidationFinding]:
        key = None
        if self._cache is not None and not upload.truncated:
            key = _ResultCache.key(upload)
            cached = self._cache.get(key)
            if cached is not None:
                return cached
        findings = [f for validator in validators for f in validator.validate(upload)]
        if key is not None and self._cache is not None:
            self._cache.put(key, findings)
        return findings
