"""Client certificates (mutual TLS) for the ICAP and HTTP engines.

The fake servers here demand a client certificate. The rules: with the right certificate the
verdict comes through; with none, an untrusted one, or a key that cannot be unlocked, nothing
does. A file problem stops construction (start-up); a server that refuses us fails the scan.
"""

from __future__ import annotations

import pytest

from tests.test_scanners.test_http import FakeApi, scanner
from tests.test_scanners.test_icap import CLEAN, FakeIcap, threat
from upload_sentinel.scanners import ScanError
from upload_sentinel.scanners.icap import IcapScanner


@pytest.fixture
def icap(mtls):
    servers = []

    def make(reply):
        servers.append(FakeIcap(reply, mtls["server"]))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


@pytest.fixture
def api(mtls):
    servers = []

    def make(reply):
        servers.append(FakeApi(reply, mtls["server"]))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


class TestIcap:
    def test_the_right_certificate_gets_a_verdict(self, icap, mtls):
        s = icap(threat(b"X-Virus-ID: EICAR"))
        scan = IcapScanner(s.url, ca_file=mtls["ca"], cert_file=mtls["cert"], key_file=mtls["key"])
        assert scan.scan(b"x") == ["EICAR"]

    def test_cert_and_key_in_one_file(self, icap, mtls):
        s = icap(CLEAN)
        assert IcapScanner(s.url, ca_file=mtls["ca"], cert_file=mtls["combined"]).scan(b"x") == []

    def test_a_locked_key_with_its_password(self, icap, mtls):
        s = icap(CLEAN)
        scan = IcapScanner(
            s.url, ca_file=mtls["ca"], cert_file=mtls["cert"], key_file=mtls["locked_key"],
            key_password=mtls["password"],
        )  # fmt: skip
        assert scan.scan(b"x") == []

    def test_no_certificate_fails_the_scan(self, icap, mtls):
        s = icap(CLEAN)
        with pytest.raises(ScanError):
            IcapScanner(s.url, ca_file=mtls["ca"], timeout=2).scan(b"x")

    def test_an_untrusted_certificate_fails_the_scan(self, icap, mtls):
        s = icap(CLEAN)
        scan = IcapScanner(
            s.url, ca_file=mtls["ca"], cert_file=mtls["stranger_cert"],
            key_file=mtls["stranger_key"], timeout=2,
        )  # fmt: skip
        with pytest.raises(ScanError):
            scan.scan(b"x")


class TestHttp:
    def test_the_right_certificate_gets_a_verdict(self, api, mtls):
        s = api((200, {"status": "infected", "threats": ["EICAR"]}))
        scan = scanner(
            s.url, signatures_field="threats", ca_file=mtls["ca"], cert_file=mtls["cert"],
            key_file=mtls["key"],
        )  # fmt: skip
        assert scan.scan(b"x") == ["EICAR"]

    def test_no_certificate_fails_the_scan(self, api, mtls):
        s = api((200, {"status": "clean"}))
        with pytest.raises(ScanError):
            scanner(s.url, ca_file=mtls["ca"], timeout=2).scan(b"x")


class TestConfiguration:
    @pytest.mark.parametrize("engine", ["icap", "http"])
    @pytest.mark.parametrize(
        "bad",
        [
            {"cert_file": "/no/such/cert.pem"},
            {"cert_file": "CERT", "key_file": "/no/such/key.pem"},
            {"cert_file": "CERT"},  # no key: the cert file holds none
            {"cert_file": "CERT", "key_file": "LOCKED"},  # locked, no password
            {"cert_file": "CERT", "key_file": "LOCKED", "key_password": "wrong"},
            {"cert_file": "CERT", "key_file": "STRANGER_KEY"},  # key does not match
            {"key_file": "KEY"},  # a key with no certificate
            {"key_password": "s3cret"},  # a password with no certificate
        ],
        ids=lambda d: ",".join(f"{k}={v}" for k, v in d.items()),
    )
    def test_bad_files_stop_construction(self, mtls, engine, bad):
        names = {
            "CERT": "cert",
            "KEY": "key",
            "LOCKED": "locked_key",
            "STRANGER_KEY": "stranger_key",
        }
        kw = {k: mtls[names[v]] if v in names else v for k, v in bad.items()}
        with pytest.raises(ValueError):
            if engine == "icap":
                IcapScanner("icaps://scanner/avscan", **kw)
            else:
                scanner("https://scanner/scan", **kw)

    def test_a_client_certificate_with_plain_icap_is_refused(self, mtls):
        with pytest.raises(ValueError):
            IcapScanner("icap://scanner/avscan", cert_file=mtls["cert"], key_file=mtls["key"])

    def test_a_client_certificate_with_plain_http_is_refused(self, mtls):
        with pytest.raises(ValueError):
            scanner("http://127.0.0.1/scan", cert_file=mtls["cert"], key_file=mtls["key"])
