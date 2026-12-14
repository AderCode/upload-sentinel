"""Tests for the ICAP scanner (RFC 3507, RESPMOD) against a fake ICAP server.

The rule they enforce: only ``ICAP/1.0 204`` with no threat header is a clean verdict. A threat
header (X-Infection-Found, X-Virus-ID, X-Violations-Found) is a detection. Anything else (a 200
that names no threat, a 204 that names one, an error status, garbage, silence, a dropped
connection, a reply that never ends) raises, so the validator above it fails closed.
"""

from __future__ import annotations

import os
import socket
import threading
import time

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners.icap import IcapScanner

HANG = object()  # read the request, then never answer
CLOSE = object()  # read the request, then hang up without answering
ENDLESS = object()  # start an answer that never finishes its headers

CLEAN = b'ICAP/1.0 204 No Content\r\nISTag: "t1"\r\n\r\n'


def threat(header: bytes) -> bytes:
    return b'ICAP/1.0 200 OK\r\nISTag: "t1"\r\n' + header + b"\r\nEncapsulated: null-body=0\r\n\r\n"


class FakeIcap:
    """Answers one RESPMOD: reads the ICAP headers and the chunked body, then sends ``reply``."""

    def __init__(self, reply, context=None):
        self.reply = reply
        self.context = context
        self.head = b""
        self.body = b""
        self.released = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        scheme = "icap" if context is None else "icaps"
        self.url = f"{scheme}://127.0.0.1:{self.port}/avscan"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        if self.context is not None:
            try:
                conn = self.context.wrap_socket(conn, server_side=True)
            except OSError:  # the client refused our certificate
                conn.close()
                return
        with conn:
            try:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    part = conn.recv(65536)
                    if not part:
                        return
                    buf += part
                self.head, _, rest = buf.partition(b"\r\n\r\n")
                start = int(self.head.rpartition(b"res-body=")[2])

                def done(rest):
                    body = rest[start:]
                    return body == b"0\r\n\r\n" or body.endswith(b"\r\n0\r\n\r\n")

                while not done(rest):
                    part = conn.recv(65536)
                    if not part:
                        return
                    rest += part
                self.body = rest
                if self.reply is HANG:
                    self.released.wait(30)
                elif self.reply is ENDLESS:
                    conn.sendall(b"ICAP/1.0 200 OK\r\nX-Pad: " + b"A" * 100_000)
                    time.sleep(5)
                elif self.reply is not CLOSE:
                    conn.sendall(self.reply)
            except OSError:
                pass

    def headers(self) -> dict[str, str]:
        lines = self.head.decode("latin-1").split("\r\n")[1:]
        return {k.lower(): v.strip() for k, _, v in (line.partition(":") for line in lines)}

    def close(self):
        self.released.set()
        self.sock.close()


@pytest.fixture
def fake():
    servers = []

    def make(reply, context=None):
        s = FakeIcap(reply, context)
        servers.append(s)
        return s

    yield make
    for s in servers:
        s.close()


def dechunk(data: bytes) -> bytes:
    out = b""
    while True:
        size_line, _, data = data.partition(b"\r\n")
        size = int(size_line, 16)
        if size == 0:
            return out
        out, data = out + data[:size], data[size + 2 :]


class TestVerdicts:
    def test_204_is_clean(self, fake):
        assert IcapScanner(fake(CLEAN).url).scan(b"hello") == []

    def test_x_infection_found_names_the_threat(self, fake):
        s = fake(threat(b"X-Infection-Found: Type=0; Resolution=2; Threat=Eicar-Test-Signature;"))
        assert IcapScanner(s.url).scan(b"x") == ["Eicar-Test-Signature"]

    def test_x_virus_id_names_the_threat(self, fake):
        s = fake(threat(b"x-virus-id: Win.Test.EICAR_HDB-1"))
        assert IcapScanner(s.url).scan(b"x") == ["Win.Test.EICAR_HDB-1"]

    def test_x_violations_found_is_a_detection(self, fake):
        s = fake(threat(b"X-Violations-Found: 1\r\n\tupload\r\n\tEICAR\r\n\t1\r\n\t2"))
        names = IcapScanner(s.url).scan(b"x")
        assert names and all(isinstance(n, str) for n in names)

    @pytest.mark.parametrize("fold", [b" ", b"\t", b" \t", b"\t "], ids=repr)
    def test_a_204_with_a_folded_header_line_raises(self, fake, fold):
        reply = b'ICAP/1.0 204 No Content\r\nISTag: "t1"\r\n' + fold + b"X-Virus-ID: EICAR\r\n\r\n"
        with pytest.raises(ScanError):
            IcapScanner(fake(reply).url, timeout=2).scan(b"x")

    @pytest.mark.parametrize("fold", [b" ", b"\t"], ids=repr)
    def test_a_200_with_folded_threat_lines_is_still_a_detection(self, fake, fold):
        s = fake(threat(b"X-Violations-Found: 1\r\n" + fold + b"upload\r\n" + fold + b"EICAR"))
        assert IcapScanner(s.url).scan(b"x")

    @pytest.mark.parametrize(
        "reply",
        [
            b"ICAP/1.0 200 OK\r\nEncapsulated: null-body=0\r\n\r\n",  # names no threat
            b"ICAP/1.0 204 No Content\r\nX-Virus-ID: EICAR\r\n\r\n",  # clean and infected
            b"ICAP/1.0 500 Server Error\r\n\r\n",
            b"ICAP/1.0 404 Service Not Found\r\n\r\n",
            b"ICAP/1.0 403 Forbidden\r\nX-Virus-ID: EICAR\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",  # not an ICAP server
            b"ICAP/1.0 2040 No Content\r\n\r\n",
            b"garbage\r\n\r\n",
            b"ICAP/1.0 204 No Content\r\n",  # headers never end
        ],
        ids=lambda r: r[:30].decode("latin-1"),
    )
    def test_anything_else_raises(self, fake, reply):
        with pytest.raises(ScanError):
            IcapScanner(fake(reply).url, timeout=2).scan(b"x")


class TestProtocol:
    def test_sends_a_respmod_with_the_exact_bytes(self, fake):
        s = fake(CLEAN)
        data = bytes(range(256)) * 10
        IcapScanner(s.url).scan(data)
        assert s.head.split(b"\r\n")[0] == f"RESPMOD {s.url} ICAP/1.0".encode()
        headers = s.headers()
        assert headers["host"] == f"127.0.0.1:{s.port}"
        assert headers["allow"] == "204"
        req_len, res_len = (int(p.split("=")[1]) for p in headers["encapsulated"].split(",")[1:])
        assert s.body[:req_len].startswith(b"GET ") and s.body[:req_len].endswith(b"\r\n\r\n")
        res_hdr = s.body[req_len:res_len]
        assert f"Content-Length: {len(data)}".encode() in res_hdr
        assert dechunk(s.body[res_len:]) == data

    def test_large_and_empty_files_arrive_whole(self, fake):
        for data in (os.urandom(300_000), b""):
            s = fake(CLEAN)
            IcapScanner(s.url).scan(data)
            req_len, res_len = (
                int(p.split("=")[1]) for p in s.headers()["encapsulated"].split(",")[1:]
            )
            assert dechunk(s.body[res_len:]) == data


class TestFailures:
    def test_hang_times_out_within_the_budget(self, fake):
        start = time.monotonic()
        with pytest.raises(ScanError):
            IcapScanner(fake(HANG).url, timeout=1).scan(b"x")
        assert time.monotonic() - start < 1 + 5  # the server holds on for 30 s

    def test_endless_headers_are_cut_off(self, fake):
        with pytest.raises(ScanError):
            IcapScanner(fake(ENDLESS).url, timeout=2).scan(b"x")

    def test_hang_up_without_answer(self, fake):
        with pytest.raises(ScanError):
            IcapScanner(fake(CLOSE).url).scan(b"x")

    def test_unreachable_server(self):
        with pytest.raises(ScanError):
            IcapScanner("icap://127.0.0.1:1/avscan", timeout=2).scan(b"x")


class TestUrl:
    def test_default_port(self):
        assert IcapScanner("icap://scanner.internal/avscan").port == 1344

    @pytest.mark.parametrize(
        "url",
        [
            "http://scanner/avscan",
            "icap://scanner",
            "icap:///avscan",
            "icap://scanner:0/avscan",
            "icap://scanner:70000/avscan",
            "icap://scanner:abc/avscan",
            "icap://scanner/av scan",
            "icap://scanner/avscan\r\nX-Injected: 1",
            "icap://user@scanner/avscan",
            "icap://scanner/avscan#frag",
            " icap://scanner/avscan",
        ],
    )
    def test_bad_urls_are_refused(self, url):
        with pytest.raises(ValueError):
            IcapScanner(url)


class TestTls:
    def test_a_trusted_server_gives_its_verdict(self, fake, tls):
        s = fake(threat(b"X-Virus-ID: EICAR"), context=tls[0])
        assert IcapScanner(s.url, ca_file=tls[1]).scan(b"x") == ["EICAR"]

    def test_the_bytes_arrive_whole_over_tls(self, fake, tls):
        s = fake(CLEAN, context=tls[0])
        data = os.urandom(200_000)
        assert IcapScanner(s.url, ca_file=tls[1]).scan(data) == []
        res_len = int(s.headers()["encapsulated"].rpartition("=")[2])
        assert dechunk(s.body[res_len:]) == data

    def test_an_untrusted_certificate_is_refused(self, fake, tls):
        with pytest.raises(ScanError):
            IcapScanner(fake(CLEAN, context=tls[0]).url, timeout=2).scan(b"x")

    def test_a_certificate_for_another_host_is_refused(self, fake, tls):
        s = fake(CLEAN, context=tls[0])  # the certificate names 127.0.0.1, not localhost
        url = s.url.replace("127.0.0.1", "localhost")
        with pytest.raises(ScanError):
            IcapScanner(url, ca_file=tls[1], timeout=2).scan(b"x")

    def test_a_server_that_does_not_speak_tls_fails(self, fake, tls):
        s = fake(CLEAN)  # plain ICAP behind an icaps:// url
        with pytest.raises(ScanError):
            IcapScanner(s.url.replace("icap://", "icaps://"), ca_file=tls[1], timeout=2).scan(b"x")

    def test_default_port_is_11344(self):
        assert IcapScanner("icaps://scanner.internal/avscan").port == 11344

    def test_host_header_names_a_non_default_port(self, fake, tls):
        s = fake(CLEAN, context=tls[0])
        IcapScanner(s.url, ca_file=tls[1]).scan(b"x")
        assert s.headers()["host"] == f"127.0.0.1:{s.port}"

    def test_a_ca_file_with_plain_icap_is_refused(self, tls):
        with pytest.raises(ValueError):
            IcapScanner("icap://scanner/avscan", ca_file=tls[1])

    def test_a_missing_ca_file_is_refused(self):
        with pytest.raises(ValueError):
            IcapScanner("icaps://scanner/avscan", ca_file="/no/such/ca.pem")


class TestEndToEnd:
    def test_a_detection_fails_the_upload(self, fake):
        s = fake(threat(b"X-Virus-ID: EICAR"))
        sentinel = UploadSentinel(scanner=IcapScanner(s.url))
        result = sentinel.validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_an_unreachable_server_fails_the_upload(self):
        sentinel = UploadSentinel(scanner=IcapScanner("icap://127.0.0.1:1/av", timeout=2))
        result = sentinel.validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)
