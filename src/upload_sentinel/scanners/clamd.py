"""ClamAV engine: scan bytes through a running ``clamd`` daemon over its INSTREAM protocol.

Only the standard library is used (no ``clamd`` package), and nothing is written to disk: the
bytes go straight down the socket. The scanner is strict about what it accepts. Exactly
``stream: OK`` is a clean verdict and ``stream: <name> FOUND`` is a detection; anything else, an
``ERROR`` reply, garbage, silence, a dropped connection or a reply that is too long, raises
:class:`ScanError`, which the malware validator turns into a failed finding.
"""

from __future__ import annotations

import math
import socket
import struct
import time

CHUNK_SIZE = 64 * 1024
MAX_REPLY = 4096
_PREFIX = "stream: "
_FOUND = " FOUND"


class ScanError(Exception):
    """The engine could not give a trustworthy verdict."""


def _printable(raw: bytes, limit: int = 200) -> str:
    text = "".join(chr(b) if 32 <= b < 127 else "?" for b in raw[:limit])
    return text + ("..." if len(raw) > limit else "")


class ClamdScanner:
    """Scan with a clamd daemon.

    ``address`` is ``host:port`` (for example ``127.0.0.1:3310`` or ``[::1]:3310``) or the path
    of a Unix socket (``/var/run/clamav/clamd.ctl``). ``timeout`` is the budget in seconds for the
    **whole** scan (connect, send and reply), not for each call. Resolving a host *name* is the one
    step it cannot bound, so prefer an IP address. clamd refuses files larger than
    its own ``StreamMaxLength``; that arrives as an ``ERROR`` reply and is a scan failure.
    """

    def __init__(self, address: str = "127.0.0.1:3310", timeout: float = 10.0) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a number of seconds")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive, finite number of seconds")
        self.timeout = float(timeout)
        self._unix: str | None = None
        self._host = ""
        self._port = 0
        if address.startswith("/"):
            if not hasattr(socket, "AF_UNIX"):
                raise ValueError("Unix sockets are not available on this platform")
            self._unix = address
            return
        host, sep, port = address.rpartition(":")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not sep or not host or not port.isascii() or not port.isdigit():
            raise ValueError(f"address must be host:port or a socket path, got {address!r}")
        if not 1 <= int(port) <= 65535:
            raise ValueError(f"port out of range in {address!r}")
        self._host, self._port = host, int(port)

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
            raise ScanError(f"cannot reach clamd: {type(exc).__name__}") from exc
        with sock:
            try:
                sock.settimeout(remaining())
                sock.sendall(b"zINSTREAM\0")
                view = memoryview(data)
                for start in range(0, len(view), CHUNK_SIZE):
                    chunk = view[start : start + CHUNK_SIZE]
                    sock.settimeout(remaining())
                    sock.sendall(struct.pack(">I", len(chunk)) + chunk.tobytes())
                sock.settimeout(remaining())
                sock.sendall(struct.pack(">I", 0))
            except OSError as exc:
                # clamd answers and hangs up when it rejects the stream (e.g. too large).
                reply = self._read_reply(sock, remaining, quiet=True)
                detail = f": {reply}" if reply else ""
                raise ScanError(f"connection closed while sending{detail}") from exc
            return self._parse(self._read_reply(sock, remaining))

    def _connect(self, remaining) -> socket.socket:  # type: ignore[no-untyped-def]
        if self._unix is not None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(remaining())
                sock.connect(self._unix)
            except OSError:
                sock.close()
                raise
            return sock
        # Try each resolved address with only what is left of the budget (create_connection
        # would give every address the full timeout). Name resolution itself is not bounded.
        last: OSError = OSError("no address to connect to")
        for family, kind, proto, _, addr in socket.getaddrinfo(
            self._host, self._port, type=socket.SOCK_STREAM
        ):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(remaining())
                sock.connect(addr)
                return sock
            except OSError as exc:
                sock.close()
                last = exc
        raise last

    def _read_reply(self, sock: socket.socket, remaining, quiet: bool = False) -> str:  # type: ignore[no-untyped-def]
        buf = b""
        try:
            while b"\0" not in buf:
                if len(buf) > MAX_REPLY:
                    raise ScanError("reply from clamd is too long")
                sock.settimeout(remaining())
                part = sock.recv(1024)
                if not part:
                    if quiet:
                        return _printable(buf)
                    raise ScanError("clamd closed the connection without a complete reply")
                buf += part
        except OSError as exc:
            if quiet:
                return _printable(buf)
            raise ScanError(f"no reply from clamd: {type(exc).__name__}") from exc
        except ScanError:
            if quiet:
                return _printable(buf)
            raise
        reply, _, trailing = buf.partition(b"\0")
        if trailing:
            raise ScanError("clamd sent data after the end of its reply")
        return reply.decode("latin-1")

    @staticmethod
    def _parse(reply: str) -> list[str]:
        if not reply.startswith(_PREFIX):
            raise ScanError(f"unexpected reply from clamd: {_printable(reply.encode('latin-1'))}")
        body = reply[len(_PREFIX) :]
        if body == "OK":
            return []
        if body.endswith(_FOUND):
            name = body[: -len(_FOUND)]
            if name and all(" " <= c <= "~" for c in name):
                return [name]
        raise ScanError(f"unexpected reply from clamd: {_printable(reply.encode('latin-1'))}")
