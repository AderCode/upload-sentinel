"""Fixtures shared by the scanner tests."""

from __future__ import annotations

import shutil
import ssl
import subprocess

import pytest


@pytest.fixture(scope="session")
def tls(tmp_path_factory):
    """A self-signed certificate for 127.0.0.1: (server context, path of the cert to trust)."""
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


@pytest.fixture(scope="session")
def mtls(tls, tmp_path_factory):
    """A server context that demands a client certificate, plus the client's files.

    Keys: ``server`` (context), ``ca`` (server cert to trust), ``cert``/``key`` (client),
    ``combined`` (cert and key in one file), ``locked_key`` (the key encrypted with ``password``),
    ``stranger_cert``/``stranger_key`` (a client certificate the server does not trust).
    """
    d = tmp_path_factory.mktemp("mtls")

    def make_cert(name):
        cert, key = d / f"{name}.pem", d / f"{name}-key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )  # fmt: skip
        return cert, key

    cert, key = make_cert("upload-sentinel")
    stranger_cert, stranger_key = make_cert("stranger")
    combined = d / "combined.pem"
    combined.write_bytes(cert.read_bytes() + key.read_bytes())
    locked = d / "locked-key.pem"
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-aes256", "-passout", "pass:s3cret",
         "-out", str(locked)],
        check=True, capture_output=True,
    )  # fmt: skip
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(*_server_files(tls))
    server.verify_mode = ssl.CERT_REQUIRED
    server.load_verify_locations(cert)
    return {
        "server": server, "ca": tls[1], "cert": str(cert), "key": str(key),
        "combined": str(combined), "locked_key": str(locked), "password": "s3cret",
        "stranger_cert": str(stranger_cert), "stranger_key": str(stranger_key),
    }  # fmt: skip


def _server_files(tls):
    cert = tls[1]
    return cert, cert.replace("cert.pem", "key.pem")
