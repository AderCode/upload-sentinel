"""Scanner connections are closed when the scan's time budget runs out while connecting.

The budget raises ScanError, not OSError, so a socket opened just before the budget is checked
must still be closed on that path. Otherwise each timed-out scan leaves a socket for the garbage
collector, which a busy service under a slow or unreachable scanner turns into a steady leak.
"""

from __future__ import annotations

import gc
import os
import socket
import threading
import warnings

import pytest

from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners._common import connect_tcp
from upload_sentinel.scanners.clamd import ClamdScanner


def _resource_warnings(call) -> list[str]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(ScanError):
            call()
        gc.collect()
    return [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)]


def _budget(calls_allowed: int):
    """A ``remaining`` that gives time ``calls_allowed`` times, then says the budget is spent."""
    left = [calls_allowed]

    def remaining() -> float:
        if left[0] <= 0:
            raise ScanError("scan timed out")
        left[0] -= 1
        return 5.0

    return remaining


@pytest.fixture
def listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)

    def accept() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.close()

    threading.Thread(target=accept, daemon=True).start()
    yield server.getsockname()[1]
    server.close()


def test_budget_spent_before_connecting(listener):
    call = lambda: connect_tcp("127.0.0.1", listener, _budget(0))  # noqa: E731
    assert _resource_warnings(call) == []


def test_budget_spent_after_the_handshake(listener):
    # The wrapped socket is the one to close here, not the raw one it was made from.
    def wrap(sock: socket.socket) -> socket.socket:
        return socket.socket(fileno=sock.detach())

    call = lambda: connect_tcp("127.0.0.1", listener, _budget(1), wrap)  # noqa: E731
    assert _resource_warnings(call) == []


@pytest.mark.skipif(os.name == "nt", reason="Unix sockets")
def test_clamd_unix_socket_budget_spent_before_connecting(tmp_path):
    scanner = ClamdScanner(str(tmp_path / "clamd.sock"))
    assert _resource_warnings(lambda: scanner._connect(_budget(0))) == []
