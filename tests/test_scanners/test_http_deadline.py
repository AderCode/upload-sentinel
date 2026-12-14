"""HttpScanner's timeout bounds the whole exchange, however slowly the server sends its reply:
a header dripped a byte at a time, a body dripped a byte at a time, or "100 Continue" replies
without end."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from upload_sentinel.scanners import HttpScanner
from upload_sentinel.scanners.errors import ScanError

BODY = b'{"verdict":"clean"}'


def _drip(conn: socket.socket, mode: str, stop: threading.Event) -> None:
    give_up = time.monotonic() + 15  # so a regression fails the test instead of hanging it

    def dripping() -> bool:
        return not stop.is_set() and time.monotonic() < give_up

    try:
        conn.settimeout(5)
        request = b""
        while b"\r\n\r\n" not in request:
            request += conn.recv(65536)
        if mode == "continue":
            while dripping():
                conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                time.sleep(0.05)
            return
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        if mode == "headers":
            conn.sendall(head + b"X-Pad: ")
            while dripping():
                conn.sendall(b"a")
                time.sleep(0.1)
        else:
            conn.sendall(head + b"Content-Length: 100000\r\n\r\n")
            while dripping():
                conn.sendall(b" ")
                time.sleep(0.1)
    except OSError:
        pass
    finally:
        conn.close()


@pytest.fixture
def dripping():
    stop = threading.Event()
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)

    def serve(mode: str) -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            threading.Thread(target=_drip, args=(conn, mode, stop), daemon=True).start()

    def start(mode: str) -> str:
        threading.Thread(target=serve, args=(mode,), daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}/scan"

    yield start
    stop.set()
    time.sleep(0.2)
    listener.close()


@pytest.mark.parametrize("mode", ["headers", "body", "continue"])
def test_a_slow_reply_cannot_outlast_the_timeout(dripping, mode):
    scanner = HttpScanner(
        dripping(mode),
        verdict_field="verdict",
        clean_values=["clean"],
        detected_values=["infected"],
        timeout=1.0,
    )
    start = time.monotonic()
    with pytest.raises(ScanError, match="timed out"):
        scanner.scan(b"hello")
    assert time.monotonic() - start < 1 + 4  # the server drips for 15 s
