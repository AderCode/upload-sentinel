"""Tests for the HTTP scanner against a fake scanning API.

The rule they enforce: a file is clean only when the API answers 200 with JSON whose verdict field
holds one of the configured clean values (same type, same value) and names no signature. A
configured detected value is a detection. Anything else (another status, a redirect, a body that
is not JSON or too large, a missing or unknown verdict, silence, a timeout, a certificate that
does not verify) raises, so the validator above it fails closed.
"""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners.http_scanner import HttpScanner

HANG = object()


class FakeApi:
    """Answers POST requests with ``reply``: (status, body) or (status, body, headers), or HANG."""

    def __init__(self, reply, context: ssl.SSLContext | None = None):
        self.reply = reply
        self.released = threading.Event()
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - http.server naming
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                api.requests.append((self.command, self.path, dict(self.headers), body))
                if api.reply is HANG:
                    api.released.wait(5)
                    return
                status, payload, *extra = api.reply
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                for key, value in (extra[0] if extra else {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        if context is not None:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        scheme = "https" if context is not None else "http"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_port}/v1/scan"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.released.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def api():
    servers = []

    def make(reply, **kw):
        servers.append(FakeApi(reply, **kw))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


def scanner(url, **kw):
    kw.setdefault("verdict_field", "status")
    kw.setdefault("clean_values", ["clean"])
    kw.setdefault("detected_values", ["infected"])
    return HttpScanner(url, **kw)


class TestVerdicts:
    def test_clean(self, api):
        assert scanner(api((200, {"status": "clean"})).url).scan(b"x") == []

    def test_detection_with_a_list_of_names(self, api):
        s = api((200, {"status": "infected", "threats": ["EICAR", "Trojan.X"]}))
        assert scanner(s.url, signatures_field="threats").scan(b"x") == ["EICAR", "Trojan.X"]

    def test_detection_with_one_name(self, api):
        s = api((200, {"status": "infected", "threats": "EICAR"}))
        assert scanner(s.url, signatures_field="threats").scan(b"x") == ["EICAR"]

    def test_detection_without_names_is_still_a_detection(self, api):
        names = scanner(api((200, {"status": "infected"})).url).scan(b"x")
        assert names and all(isinstance(n, str) for n in names)

    def test_a_nested_verdict(self, api):
        s = api((200, {"result": {"verdict": "clean"}}))
        assert scanner(s.url, verdict_field="result.verdict").scan(b"x") == []

    def test_boolean_verdicts_compare_by_type(self, api):
        kw = {"verdict_field": "infected", "clean_values": [False], "detected_values": [True]}
        assert scanner(api((200, {"infected": False})).url, **kw).scan(b"x") == []
        for not_a_bool in (0, "false", None):
            with pytest.raises(ScanError):
                scanner(api((200, {"infected": not_a_bool})).url, **kw).scan(b"x")

    @pytest.mark.parametrize(
        "reply",
        [
            (200, {"status": "pending"}),  # neither clean nor detected
            (200, {"status": "CLEAN"}),
            (200, {"verdict": "clean"}),  # field missing
            (200, {"status": None}),
            (200, ["clean"]),
            (200, b"clean"),  # not JSON
            (200, b""),
            (200, {"status": "clean", "threats": ["EICAR"]}),  # clean but names a threat
            (201, {"status": "clean"}),
            (204, b""),
            (302, b"", {"Location": "/elsewhere"}),
            (401, {"status": "clean"}),
            (500, {"status": "clean"}),
            (200, b'{"status": "clean", "pad": "' + b"A" * 2_000_000 + b'"}'),  # too large
        ],
        ids=lambda r: repr(r)[:60],
    )
    def test_anything_else_raises(self, api, reply):
        s = api(reply)
        with pytest.raises(ScanError):
            scanner(s.url, signatures_field="threats", timeout=3).scan(b"x")
        assert len(s.requests) == 1  # a redirect is never followed


class TestRequest:
    def test_raw_body_is_the_exact_bytes(self, api):
        s = api((200, {"status": "clean"}))
        data = bytes(range(256)) * 50
        scanner(s.url).scan(data)
        method, path, headers, body = s.requests[0]
        assert (method, path, body) == ("POST", "/v1/scan", data)
        assert headers["Content-Type"] == "application/octet-stream"
        assert "Authorization" not in headers

    def test_api_key_header(self, api):
        s = api((200, {"status": "clean"}))
        scanner(s.url, api_key="k-123").scan(b"x")
        assert s.requests[0][2]["Authorization"] == "Bearer k-123"
        s = api((200, {"status": "clean"}))
        scanner(s.url, api_key="k-123", api_key_header="X-API-Key", api_key_prefix="").scan(b"x")
        assert s.requests[0][2]["X-API-Key"] == "k-123"

    def test_multipart_sends_the_bytes_without_the_filename(self, api):
        s = api((200, {"status": "clean"}))
        data = b"--not-a-boundary\r\n" + bytes(range(256))
        scanner(s.url, body="multipart", file_field="inputFile").scan(data)
        _, _, headers, body = s.requests[0]
        boundary = headers["Content-Type"].split("boundary=")[1].encode()
        assert headers["Content-Type"].startswith("multipart/form-data; boundary=")
        assert b'name="inputFile"; filename="upload"' in body
        assert body.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--" + boundary, 1)[0] == data


class TestFailures:
    def test_hang_times_out_within_the_budget(self, api):
        start = time.monotonic()
        with pytest.raises(ScanError):
            scanner(api(HANG).url, timeout=1).scan(b"x")
        assert time.monotonic() - start < 3

    def test_unreachable(self):
        with pytest.raises(ScanError):
            scanner("http://127.0.0.1:1/scan", timeout=2).scan(b"x")


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("openssl is needed to make a test certificate")
    d = tmp_path_factory.mktemp("tls")
    cert, key = d / "cert.pem", d / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context, str(cert)


class TestTls:
    def test_an_untrusted_certificate_is_refused(self, api, tls):
        with pytest.raises(ScanError):
            scanner(api((200, {"status": "clean"}), context=tls[0]).url).scan(b"x")

    def test_a_private_ca_file_is_trusted(self, api, tls):
        s = api((200, {"status": "clean"}), context=tls[0])
        assert scanner(s.url, ca_file=tls[1]).scan(b"x") == []


class TestConfiguration:
    @pytest.mark.parametrize(
        "url",
        [
            "http://scanner.example.com/scan",  # plain HTTP only to this machine
            "http://10.0.0.5/scan",
            "ftp://scanner/scan",
            "https://user:pw@scanner/scan",
            "https://scanner/scan\r\nX-Injected: 1",
            "https://scanner/scan#frag",
            "https:///scan",
            " https://scanner/scan",
        ],
    )
    def test_bad_urls_are_refused(self, url):
        with pytest.raises(ValueError):
            scanner(url)

    def test_loopback_http_is_allowed(self):
        for host in ("127.0.0.1", "localhost", "[::1]"):
            scanner(f"http://{host}:8080/scan")

    @pytest.mark.parametrize(
        "kw",
        [
            {"clean_values": []},
            {"clean_values": "clean"},
            {"detected_values": []},
            {"clean_values": ["x"], "detected_values": ["x"]},
            {"clean_values": [None]},
            {"clean_values": [1.5]},
            {"verdict_field": ""},
            {"verdict_field": "a..b"},
            {"api_key": "k\r\nX-Injected: 1"},
            {"api_key": "k", "api_key_header": "Bad Header"},
            {"body": "form"},
            {"body": "multipart", "file_field": 'a"b'},
            {"timeout": 0},
            {"ca_file": "/no/such/ca.pem"},
        ],
        ids=repr,
    )
    def test_bad_settings_are_refused(self, kw):
        with pytest.raises(ValueError):
            scanner("https://scanner/scan", **kw)


class TestEndToEnd:
    def test_a_detection_fails_the_upload(self, api):
        s = api((200, {"status": "infected"}))
        result = UploadSentinel(scan_malware=scanner(s.url)).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_an_unknown_verdict_fails_the_upload(self, api):
        s = api((200, {"status": "queued"}))
        result = UploadSentinel(scan_malware=scanner(s.url)).validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)
