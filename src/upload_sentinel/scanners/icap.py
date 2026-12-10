"""ICAP engine: send the bytes to an ICAP server (RFC 3507) as a RESPMOD request.

Many commercial antivirus and DLP products speak ICAP, so one adapter reaches them all. Only the
standard library is used, nothing is written to disk, and the verdict is read strictly:

- ``ICAP/1.0 204`` with no threat header is clean (we send ``Allow: 204``);
- a threat header (``X-Infection-Found``, ``X-Virus-ID`` or ``X-Violations-Found``) is a detection;
- anything else, including a ``200`` that names no threat, raises :class:`ScanError`.

``icaps://`` is ICAP over TLS: the server's certificate and host name are checked against the
system CAs, plus ``ca_file`` for a private CA. Plain ``icap://`` is unencrypted, so run that server
where only your services can reach it, as with clamd.
"""

from __future__ import annotations

import math
import socket
import time

from upload_sentinel.scanners._tls import check_tls_only, tls_context
from upload_sentinel.scanners.errors import ScanError

DEFAULT_PORT = 1344
DEFAULT_TLS_PORT = 11344
CHUNK_SIZE = 64 * 1024
MAX_REPLY_HEADERS = 16 * 1024
THREAT_HEADERS = ("x-infection-found", "x-virus-id", "x-violations-found")
_URL_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/%!$&'()*+,;=:[]?"
)


def parse_icap_url(url: str) -> tuple[bool, str, int, str]:
    """Split ``icap[s]://host[:port]/service`` into (tls, host, port, URL); else ValueError."""
    if not isinstance(url, str) or not url.startswith(("icap://", "icaps://")):
        raise ValueError(f"ICAP url must start with icap:// or icaps://, got {url!r}")
    if not set(url) <= _URL_CHARS:
        raise ValueError(f"ICAP url has characters that are not allowed: {url!r}")
    tls = url.startswith("icaps://")
    authority, slash, service = url.partition("://")[2].partition("/")
    if not slash or not service.strip("/"):
        raise ValueError(f"ICAP url must name a service path, such as icap://host/avscan: {url!r}")
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port_text = rest[1:] if rest.startswith(":") else ("" if not rest else None)
    else:
        host, _, port_text = authority.partition(":")
    if not host or port_text is None or (port_text and not port_text.isdigit()):
        raise ValueError(f"ICAP url must be icap[s]://host[:port]/service, got {url!r}")
    port = int(port_text) if port_text else (DEFAULT_TLS_PORT if tls else DEFAULT_PORT)
    if not 1 <= port <= 65535:
        raise ValueError(f"ICAP port out of range in {url!r}")
    return tls, host, port, url


def _threat_names(headers: dict[str, str]) -> list[str]:
    names = []
    for key in THREAT_HEADERS:
        if key not in headers:
            continue
        value = headers[key]
        if key == "x-infection-found":
            parts = dict(p.strip().partition("=")[::2] for p in value.split(";") if "=" in p)
            value = parts.get("Threat", value)
        names.append(value.strip())
    return names


class IcapScanner:
    """Scan with an ICAP server.

    ``url`` is ``icap://host[:port]/service`` (port 1344 by default) or ``icaps://`` for ICAP over
    TLS (port 11344 by default); the service path is vendor-specific, often ``/avscan`` or
    ``/srv_clamav``. Resolving a host *name* is not bounded by ``timeout``, so prefer an IP
    address, as with :class:`ClamdScanner`. With ``icaps://`` only: ``ca_file`` trusts a
    private CA as well as the system ones, and ``cert_file``/``key_file``/``key_password`` give
    a client certificate to servers that demand one. ``timeout`` is the budget in seconds for
    the whole scan, as with :class:`ClamdScanner`.
    """

    def __init__(
        self,
        url: str,
        timeout: float = 10.0,
        *,
        ca_file: str | None = None,
        cert_file: str | None = None,
        key_file: str | None = None,
        key_password: str | None = None,
    ) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a number of seconds")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive, finite number of seconds")
        tls, self.host, self.port, self.url = parse_icap_url(url)
        self.default_port = DEFAULT_TLS_PORT if tls else DEFAULT_PORT
        settings = {
            "ca_file": ca_file, "cert_file": cert_file, "key_file": key_file,
            "key_password": key_password,
        }  # fmt: skip
        check_tls_only("icaps://", tls, **settings)
        self.context = tls_context(**settings) if tls else None
        self.timeout = float(timeout)

    def scan(self, data: bytes) -> list[str]:
        deadline = time.monotonic() + self.timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise ScanError("scan timed out")
            return left

        try:
            sock = self._connect(remaining)
        except OSError as exc:
            raise ScanError(f"cannot reach the ICAP server: {type(exc).__name__}") from exc
        with sock:
            try:
                for piece in self._request(data):
                    sock.settimeout(remaining())
                    sock.sendall(piece)
            except OSError as exc:
                raise ScanError(f"connection failed while sending: {type(exc).__name__}") from exc
            return self._verdict(self._read_headers(sock, remaining))

    def _request(self, data: bytes):  # type: ignore[no-untyped-def]
        req_hdr = b"GET / HTTP/1.1\r\nHost: upload-sentinel\r\n\r\n"
        res_hdr = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            + f"Content-Length: {len(data)}\r\n\r\n".encode()
        )
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == self.default_port else f":{self.port}"
        yield (
            (
                f"RESPMOD {self.url} ICAP/1.0\r\nHost: {host}{port}\r\nAllow: 204\r\n"
                f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, "
                f"res-body={len(req_hdr) + len(res_hdr)}\r\n\r\n"
            ).encode()
            + req_hdr
            + res_hdr
        )
        view = memoryview(data)
        for start in range(0, len(view), CHUNK_SIZE):
            chunk = view[start : start + CHUNK_SIZE]
            yield f"{len(chunk):x}\r\n".encode() + chunk.tobytes() + b"\r\n"
        yield b"0\r\n\r\n"

    def _connect(self, remaining) -> socket.socket:  # type: ignore[no-untyped-def]
        last: OSError = OSError("no address to connect to")
        for family, kind, proto, _, addr in socket.getaddrinfo(
            self.host, self.port, type=socket.SOCK_STREAM
        ):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(remaining())
                sock.connect(addr)
                if self.context is None:
                    return sock
                tls_sock = self.context.wrap_socket(sock, server_hostname=self.host)
                tls_sock.settimeout(remaining())
                return tls_sock
            except OSError as exc:  # includes ssl.SSLError: a refused certificate
                sock.close()
                last = exc
        raise last

    @staticmethod
    def _read_headers(sock: socket.socket, remaining) -> bytes:  # type: ignore[no-untyped-def]
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                if len(buf) > MAX_REPLY_HEADERS:
                    raise ScanError("reply headers from the ICAP server are too long")
                sock.settimeout(remaining())
                part = sock.recv(4096)
                if not part:
                    raise ScanError("the ICAP server closed the connection without a reply")
                buf += part
        except OSError as exc:
            raise ScanError(f"no reply from the ICAP server: {type(exc).__name__}") from exc
        return buf.partition(b"\r\n\r\n")[0]

    @staticmethod
    def _verdict(head: bytes) -> list[str]:
        lines = head.decode("latin-1").split("\r\n")
        version, _, rest = lines[0].partition(" ")
        status, _, _ = rest.partition(" ")
        if version != "ICAP/1.0" or len(status) != 3 or not status.isdigit():
            raise ScanError(f"unexpected reply from the ICAP server: {lines[0][:100]!r}")
        headers: dict[str, str] = {}
        last = ""
        for line in lines[1:]:
            if line[:1] in (" ", "\t") and last:  # a folded continuation line
                headers[last] += " " + line.strip()
                continue
            key, sep, value = line.partition(":")
            if not sep:
                raise ScanError("malformed header from the ICAP server")
            last = key.strip().lower()
            headers[last] = value.strip()
        names = _threat_names(headers)
        if status == "204" and not names:
            return []
        if status == "200" and names:
            return names
        if status == "200":
            raise ScanError("the ICAP server answered 200 without naming a threat")
        raise ScanError(f"the ICAP server answered {status}")
