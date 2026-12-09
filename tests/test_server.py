"""Tests for the HTTP validation service."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("multipart")
from fastapi.testclient import TestClient  # noqa: E402

from upload_sentinel.server import create_app  # noqa: E402

POLICY = """
version: "1"
rules:
  extensions:
    allowed: [".pdf", ".png"]
  file_size:
    max: "1KB"
"""


@pytest.fixture
def policy_path(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text(POLICY)
    return p


@pytest.fixture
def client(policy_path):
    return TestClient(create_app(policy_path))


def _post(client, name, data, content_type="application/octet-stream", **kw):
    return client.post("/v1/validate", files={"file": (name, data, content_type)}, **kw)


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_valid_pdf_passes(client):
    r = _post(client, "a.pdf", b"%PDF-1.4\n%%EOF\n", "application/pdf")
    assert r.status_code == 200
    body = r.json()
    assert body["passed"] is True
    assert body["filename"] == "a.pdf"
    assert {"check", "severity", "message", "passed", "owasp_reference"} <= set(body["findings"][0])


def test_bad_extension_is_200_with_passed_false(client):
    r = _post(client, "shell.php", b"<?php ?>")
    assert r.status_code == 200
    assert r.json()["passed"] is False


def test_spoofed_png_fails(client):
    r = _post(client, "x.png", b"<?php system($_GET['c']); ?>", "image/png")
    assert r.json()["passed"] is False


def test_traversal_filename_is_rejected_not_crashed(client):
    r = _post(client, "../../etc/passwd.pdf", b"%PDF-1.4")
    assert r.status_code == 200
    assert r.json()["passed"] is False


def test_oversized_file_413(client):
    r = _post(client, "big.pdf", b"%PDF-" + b"0" * 200_000)
    assert r.status_code == 413


def test_missing_file_422(client):
    assert client.post("/v1/validate").status_code == 422


def test_docs_not_exposed(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


class TestApiKey:
    @pytest.fixture
    def secured(self, policy_path):
        return TestClient(create_app(policy_path, api_key="s3cret"))

    def test_missing_key_401(self, secured):
        assert _post(secured, "a.pdf", b"%PDF-1.4").status_code == 401

    def test_wrong_key_401(self, secured):
        r = _post(secured, "a.pdf", b"%PDF-1.4", headers={"X-API-Key": "nope"})
        assert r.status_code == 401

    def test_x_api_key_ok(self, secured):
        r = _post(secured, "a.pdf", b"%PDF-1.4", headers={"X-API-Key": "s3cret"})
        assert r.status_code == 200

    def test_bearer_ok(self, secured):
        r = _post(secured, "a.pdf", b"%PDF-1.4", headers={"Authorization": "Bearer s3cret"})
        assert r.status_code == 200

    def test_healthz_stays_open(self, secured):
        assert secured.get("/healthz").status_code == 200


def test_chunked_body_over_limit_rejected(policy_path):
    client = TestClient(create_app(policy_path))

    def gen():
        yield b"--b\r\nContent-Disposition: form-data; name=file; filename=a.pdf\r\n\r\n"
        for _ in range(100):
            yield b"0" * 4096
        yield b"\r\n--b--\r\n"

    r = client.post(
        "/v1/validate", content=gen(), headers={"Content-Type": "multipart/form-data; boundary=b"}
    )
    assert r.status_code == 413
