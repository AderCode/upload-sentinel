"""Small helpers the built-in engines share: the timeout rules and a whole-scan time budget."""

from __future__ import annotations

import math
import socket
import time
from typing import TYPE_CHECKING

from upload_sentinel.scanners.errors import ScanError

if TYPE_CHECKING:
    from collections.abc import Callable


def check_timeout(timeout: object) -> float:
    """A scan budget in seconds: a positive, finite number (``True`` is not a number here)."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a number of seconds")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive, finite number of seconds")
    return float(timeout)


class Deadline:
    """The time left of one scan's budget; asking after it has run out raises ScanError."""

    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise ScanError("scan timed out")
        return left


def connect_tcp(
    host: str,
    port: int,
    remaining: Callable[[], float],
    wrap: Callable[[socket.socket], socket.socket] | None = None,
) -> socket.socket:
    """Connect to the first address of ``host`` that answers (and that ``wrap``, such as a TLS
    handshake, accepts), giving each try only what is left of the budget;
    ``socket.create_connection`` would give each address the full timeout. Resolving the name
    itself is not bounded."""
    last: OSError = OSError("no address to connect to")
    for family, kind, proto, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(remaining())
            sock.connect(addr)
            if wrap is None:
                return sock
            wrapped = wrap(sock)
        except OSError as exc:  # includes ssl.SSLError: a refused certificate
            sock.close()
            last = exc
            continue
        except BaseException:  # the budget ran out (ScanError): close before giving up
            sock.close()
            raise
        try:
            wrapped.settimeout(remaining())
        except BaseException:
            wrapped.close()
            raise
        return wrapped
    raise last
