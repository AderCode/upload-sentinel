"""Tests for the ClamAV (clamd) scanner against a fake clamd server speaking the INSTREAM protocol.

The rule they enforce: only a reply of exactly ``stream: OK`` is a clean verdict. Everything else
(a detection, an error reply, garbage, silence, a dropped connection) is either a detection or an
exception, so the validator above it fails closed.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import tempfile
import threading
import time

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.scanners.clamd import ClamdScanner, ScanError

HANG = object()  # accept the stream, then never answer
CLOSE = object()  # accept the stream, then drop the connection without a reply
DRIBBLE = object()  # answer correctly but one byte at a time, slowly
JUNK_THEN_HANG = object()  # send a huge reply with no terminator, then keep the line open


class FakeClamd:
    """One scan per connection, like clamd's INSTREAM: command, length-prefixed chunks, reply."""

    def __init__(self, reply, early=False, sock_path=None):
        self.reply = reply
        self.early = early  # answer straight after the command, without reading the data
        self.received = b""
        self.command = b""
        self.chunk_sizes: list[int] = []
        self.terminated = False
        self.released = threading.Event()
        if sock_path:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(sock_path)
            self.address = sock_path
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.bind(("127.0.0.1", 0))
            self.address = f"127.0.0.1:{self.sock.getsockname()[1]}"
        self.sock.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _read(self, conn, n):
        buf = b""
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                raise EOFError
            buf += part
        return buf

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            try:
                cmd = b""
                while not cmd.endswith(b"\0"):
                    cmd += conn.recv(1)
                self.command = cmd
                if self.early:
                    conn.sendall(self.reply)
                    return
                while True:
                    (n,) = struct.unpack(">I", self._read(conn, 4))
                    if n == 0:
                        self.terminated = True
                        break
                    self.chunk_sizes.append(n)
                    self.received += self._read(conn, n)
                if self.reply is HANG:
                    self.released.wait(30)
                elif self.reply is DRIBBLE:
                    for b in b"stream: OK\0":
                        conn.sendall(bytes([b]))
                        time.sleep(0.3)
                elif self.reply is JUNK_THEN_HANG:
                    conn.sendall(b"stream: " + b"A" * 100_000)
                    self.released.wait(30)
                elif self.reply is not CLOSE:
                    conn.sendall(self.reply)
            except (EOFError, OSError):
                pass

    def close(self):
        self.released.set()
        self.sock.close()


@pytest.fixture
def fake():
    servers = []

    def make(reply, **kw):
        s = FakeClamd(reply, **kw)
        servers.append(s)
        return s

    yield make
    for s in servers:
        s.close()


class TestVerdicts:
    def test_clean(self, fake):
        s = fake(b"stream: OK\0")
        assert ClamdScanner(s.address).scan(b"hello") == []

    def test_detection_returns_the_name(self, fake):
        s = fake(b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
        assert ClamdScanner(s.address).scan(b"x") == ["Win.Test.EICAR_HDB-1"]

    def test_a_name_with_spaces_is_kept_whole(self, fake):
        s = fake(b"stream: Some Odd Name FOUND\0")
        assert ClamdScanner(s.address).scan(b"x") == ["Some Odd Name"]


class TestProtocol:
    def test_sends_the_instream_command_and_the_exact_bytes(self, fake):
        s = fake(b"stream: OK\0")
        data = bytes(range(256)) * 10
        ClamdScanner(s.address).scan(data)
        assert s.command == b"zINSTREAM\0"
        assert s.received == data
        assert s.terminated

    def test_large_data_is_chunked_and_reassembled(self, fake):
        s = fake(b"stream: OK\0")
        data = os.urandom(300_000)
        ClamdScanner(s.address).scan(data)
        assert s.received == data
        assert len(s.chunk_sizes) > 1 and max(s.chunk_sizes) <= 64 * 1024

    def test_empty_data_still_sends_the_terminator(self, fake):
        s = fake(b"stream: OK\0")
        assert ClamdScanner(s.address).scan(b"") == []
        assert s.terminated and s.received == b""

    @pytest.mark.skipif(sys.platform == "win32", reason="no unix sockets")
    def test_unix_socket(self, fake):
        # Unix socket paths are limited to about 100 characters, so avoid pytest's long tmp_path.
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            path = os.path.join(d, "c.sock")
            s = fake(b"stream: OK\0", sock_path=path)
            assert ClamdScanner(path).scan(b"abc") == []
            assert s.received == b"abc"


class TestFailClosed:
    @pytest.mark.parametrize(
        "reply",
        [
            b"stream: INSTREAM size limit exceeded. ERROR\0",
            b"stream: ERROR\0",
            b"UNKNOWN COMMAND\0",
            b"\0",
            b"",
            b"OK\0",
            b"stream: OK extra\0",
            b"stream:OK\0",
            b"stream:  FOUND\0",
            b"stream: FOUND\0",
            b"stream: Bad\nName FOUND\0",
            b"\xff\xfe\xfd\0",
            b"stream: ok\0",
            b"stream: OK\n",  # clamd ends a z-command reply with NUL, not a newline
            b"stream: OK\0stream: OK\0",  # one reply per scan, nothing after it
            b"stream: OK\0junk",
        ],
    )
    def test_anything_but_a_clear_verdict_raises(self, fake, reply):
        s = fake(reply)
        with pytest.raises(ScanError):
            ClamdScanner(s.address, timeout=2).scan(b"data")

    def test_a_reply_that_never_ends_is_cut_off_at_once(self, fake):
        # The line stays open, so only the length cap (not the timeout) can end this quickly.
        s = fake(JUNK_THEN_HANG)
        start = time.monotonic()
        with pytest.raises(ScanError):
            ClamdScanner(s.address, timeout=30).scan(b"data")
        assert time.monotonic() - start < 10

    def test_silence_times_out(self, fake):
        s = fake(HANG)
        start = time.monotonic()
        with pytest.raises(ScanError):
            ClamdScanner(s.address, timeout=0.4).scan(b"data")
        assert time.monotonic() - start < 0.4 + 5  # the server holds on for 30 s

    def test_a_dropped_connection_raises(self, fake):
        s = fake(CLOSE)
        with pytest.raises(ScanError):
            ClamdScanner(s.address, timeout=2).scan(b"data")

    def test_an_early_error_reply_is_reported_not_a_broken_pipe(self, fake):
        # clamd answers (and hangs up) mid-stream when the size limit is hit.
        s = fake(b"stream: INSTREAM size limit exceeded. ERROR\0", early=True)
        with pytest.raises(ScanError):
            ClamdScanner(s.address, timeout=2).scan(os.urandom(3_000_000))

    def test_connection_refused_raises(self):
        with socket.socket() as s:  # a port nothing is listening on
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with pytest.raises(ScanError):
            ClamdScanner(f"127.0.0.1:{port}", timeout=1).scan(b"x")

    def test_the_timeout_covers_the_whole_scan_not_each_call(self, fake):
        # The reply arrives one byte every 0.3 s (3 s in all). Each wait is shorter than the
        # 0.5 s budget, so a per-call timeout would let this succeed; the total budget must not.
        s = fake(DRIBBLE)
        start = time.monotonic()
        with pytest.raises(ScanError):
            ClamdScanner(s.address, timeout=0.5).scan(b"data")
        assert time.monotonic() - start < 2.5

    def test_a_slow_but_in_budget_reply_is_accepted(self, fake):
        s = fake(DRIBBLE)
        assert ClamdScanner(s.address, timeout=10).scan(b"data") == []

    @pytest.mark.parametrize(
        "bad", ["", "nohost", "host:", ":3310", "host:notaport", "host:0", "host:70000"]
    )
    def test_bad_addresses_are_rejected_up_front(self, bad):
        with pytest.raises(ValueError):
            ClamdScanner(bad)

    @pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf")])
    def test_bad_timeouts_are_rejected(self, bad):
        with pytest.raises(ValueError):
            ClamdScanner("127.0.0.1:3310", timeout=bad)


class TestThroughTheValidator:
    def test_detection_fails_the_upload(self, fake):
        s = fake(b"stream: Eicar-Test-Signature FOUND\0")
        sentinel = UploadSentinel(scanner=ClamdScanner(s.address))
        result = sentinel.validate_bytes(b"%PDF-1.4", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_an_unreachable_engine_fails_the_upload(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        sentinel = UploadSentinel(scanner=ClamdScanner(f"127.0.0.1:{port}", timeout=1))
        result = sentinel.validate_bytes(b"%PDF-1.4", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)

    def test_a_clean_reply_passes(self, fake):
        s = fake(b"stream: OK\0")
        sentinel = UploadSentinel(scanner=ClamdScanner(s.address))
        assert sentinel.validate_bytes(b"%PDF-1.4", "a.pdf").passed


@pytest.mark.skipif(
    not os.environ.get("UPLOAD_SENTINEL_TEST_CLAMD"),
    reason="set UPLOAD_SENTINEL_TEST_CLAMD=host:port (a real clamd) to run",
)
class TestRealClamd:
    EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    def test_eicar_is_detected_and_clean_data_is_not(self):
        scanner = ClamdScanner(os.environ["UPLOAD_SENTINEL_TEST_CLAMD"], timeout=30)
        assert scanner.scan(self.EICAR)
        assert scanner.scan(b"just some harmless text") == []
