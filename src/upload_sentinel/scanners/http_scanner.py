"""HTTP engine: POST the bytes to a scanning API and map its JSON answer to a verdict.

Only the standard library is used and nothing is written to disk. Fail closed: only status 200
with a JSON body (at most 1 MiB) whose verdict equals a configured value, with the same type,
counts; redirects are never followed. HTTPS is required, except plain HTTP to this machine.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import secrets
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from upload_sentinel.scanners._tls import check_tls_only, tls_context
from upload_sentinel.scanners.errors import ScanError

if TYPE_CHECKING:
    from collections.abc import Sequence

MAX_REPLY = 1024 * 1024
LOOPBACK = ("localhost", "127.0.0.1", "::1")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_FIELD = re.compile(r"[A-Za-z0-9_.-]+")
_PRINTABLE = re.compile(r"[ -~]*")

Verdict = str | int | bool


def parse_http_url(url: str) -> tuple[bool, str, int | None, str]:
    if not isinstance(url, str) or not re.fullmatch(r"[!-~]+", url) or "#" in url:
        raise ValueError(f"url must be printable ASCII with no spaces or fragment: {url!r}")
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"url must be https://host/path, got {url!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("url must not carry credentials; use api_key instead")
    if parts.scheme == "http" and parts.hostname not in LOOPBACK:
        raise ValueError(f"plain http:// is only allowed to this machine, got {url!r}")
    port = parts.port  # raises ValueError for a bad port
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return parts.scheme == "https", parts.hostname, port, path


def _check_values(name: str, values: Sequence[Verdict]) -> tuple[Verdict, ...]:
    if not isinstance(values, (list, tuple)):  # a bare string would become its characters
        raise ValueError(f"{name} must be a list, got {type(values).__name__}")
    out = tuple(values)
    if not out or not all(type(v) in (str, int, bool) for v in out):
        raise ValueError(f"{name} must be a non-empty list of strings, integers or booleans")
    return out


def _lookup(document: object, path: tuple[str, ...]) -> tuple[bool, object]:
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return False, None
        document = document[key]
    return True, document


def _matches(value: object, allowed: tuple[Verdict, ...]) -> bool:
    return any(type(value) is type(a) and value == a for a in allowed)


class HttpScanner:
    """Scan by POSTing the file to an HTTP API.

    ``verdict_field`` is a dotted path into the JSON reply (``"result.status"``);
    ``clean_values`` and ``detected_values`` list what it may hold. ``signatures_field`` (optional)
    is a dotted path to a string or list of strings naming what matched. ``body`` is ``"raw"``
    (the bytes as ``application/octet-stream``) or ``"multipart"`` (one form field, ``file_field``,
    with the filename ``upload``: the real filename is never sent). ``api_key`` is sent as
    ``<api_key_header>: <api_key_prefix><api_key>``. ``ca_file`` trusts a private CA as well as
    the system ones, and ``cert_file``/``key_file``/``key_password`` give a client certificate to
    servers that demand one (all https only). ``timeout`` is the budget in seconds for the whole
    exchange, except resolving a host *name*, which it cannot bound (prefer an IP address).
    """

    def __init__(
        self,
        url: str,
        *,
        verdict_field: str,
        clean_values: Sequence[Verdict],
        detected_values: Sequence[Verdict],
        signatures_field: str | None = None,
        api_key: str | None = None,
        api_key_header: str = "Authorization",
        api_key_prefix: str = "Bearer ",
        body: str = "raw",
        file_field: str = "file",
        ca_file: str | None = None,
        cert_file: str | None = None,
        key_file: str | None = None,
        key_password: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a number of seconds")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive, finite number of seconds")
        self.https, self.host, self.port, self.path = parse_http_url(url)
        self.verdict_path = self._path("verdict_field", verdict_field)
        self.signatures_path = (
            None if signatures_field is None else self._path("signatures_field", signatures_field)
        )
        self.clean = _check_values("clean_values", clean_values)
        self.detected = _check_values("detected_values", detected_values)
        if any(_matches(v, self.detected) for v in self.clean):
            raise ValueError("clean_values and detected_values must not share a value")
        if body not in ("raw", "multipart"):
            raise ValueError(f"body must be 'raw' or 'multipart', got {body!r}")
        if not _FIELD.fullmatch(file_field):
            raise ValueError(f"file_field must be letters, digits, '_', '.' or '-': {file_field!r}")
        self.headers: dict[str, str] = {}
        if api_key is not None:
            if not _TOKEN.fullmatch(api_key_header):
                raise ValueError(f"api_key_header is not a valid header name: {api_key_header!r}")
            value = api_key_prefix + api_key
            if not api_key or not _PRINTABLE.fullmatch(value):
                raise ValueError("api_key and api_key_prefix must be printable ASCII, one line")
            self.headers[api_key_header] = value
        self.body, self.file_field = body, file_field
        settings = {
            "ca_file": ca_file, "cert_file": cert_file, "key_file": key_file,
            "key_password": key_password,
        }  # fmt: skip
        check_tls_only("https://", self.https, **settings)
        self.context = tls_context(**settings) if self.https else None
        self.timeout = float(timeout)

    @staticmethod
    def _path(name: str, dotted: str) -> tuple[str, ...]:
        parts = tuple(dotted.split(".")) if isinstance(dotted, str) else ()
        if not parts or not all(parts):
            raise ValueError(f"{name} must be a dotted path such as 'result.status': {dotted!r}")
        return parts

    def scan(self, data: bytes) -> list[str]:
        return self._verdict(self._post(data))

    def _encode(self, data: bytes) -> tuple[bytes, str]:
        if self.body == "raw":
            return data, "application/octet-stream"
        boundary = "upload-sentinel-" + secrets.token_hex(16)
        while boundary.encode() in data:  # practically never, but a collision would corrupt
            boundary = "upload-sentinel-" + secrets.token_hex(16)
        head = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{self.file_field}"; '
            'filename="upload"\r\nContent-Type: application/octet-stream\r\n\r\n'
        ).encode()
        return head + data + f"\r\n--{boundary}--\r\n".encode(), (
            f"multipart/form-data; boundary={boundary}"
        )

    def _post(self, data: bytes) -> bytes:
        deadline = time.monotonic() + self.timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise ScanError("scan timed out")
            return left

        payload, content_type = self._encode(data)
        headers = {**self.headers, "Content-Type": content_type, "Accept": "application/json"}
        conn: http.client.HTTPConnection
        if self.context is not None:
            conn = http.client.HTTPSConnection(
                self.host, self.port, timeout=remaining(), context=self.context
            )
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=remaining())
        try:
            conn.connect()
            sock = conn.sock  # kept: http.client drops conn.sock once a reply says "close"
            sock.settimeout(remaining())
            conn.request("POST", self.path, body=payload, headers=headers)
            sock.settimeout(remaining())
            response = conn.getresponse()
            if response.status != 200:
                raise ScanError(f"the scanning API answered HTTP {response.status}")
            body = b""
            while True:
                # Once a reply says "close", http.client closes its socket object (the stream
                # stays readable), so the last timeout set above still bounds each read.
                if sock.fileno() != -1:
                    sock.settimeout(remaining())
                else:
                    remaining()
                part = response.read(65536)
                if not part:
                    return body
                body += part
                if len(body) > MAX_REPLY:
                    raise ScanError("the scanning API's reply is too large")
        except (OSError, http.client.HTTPException) as exc:
            raise ScanError(f"the scanning API failed: {type(exc).__name__}") from exc
        finally:
            conn.close()

    def _verdict(self, body: bytes) -> list[str]:
        try:
            document = json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ScanError("the scanning API's reply is not JSON") from exc
        found, verdict = _lookup(document, self.verdict_path)
        if not found:
            raise ScanError("the scanning API's reply has no verdict field")
        _, names = (
            (False, None)
            if self.signatures_path is None
            else _lookup(document, self.signatures_path)
        )
        if isinstance(names, str):
            names = [names] if names else []
        if _matches(verdict, self.clean):
            if names:
                raise ScanError("the scanning API said clean but also named a signature")
            return []
        if _matches(verdict, self.detected):
            if isinstance(names, list) and names and all(isinstance(n, str) for n in names):
                return list(names)
            return [f"{'.'.join(self.verdict_path)}={verdict!r}"]
        raise ScanError(f"the scanning API returned an unknown verdict: {verdict!r:.100}")
