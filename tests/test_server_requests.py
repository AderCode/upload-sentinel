"""The service refuses a request without the API key before reading its body, answers
/healthz on the event loop, takes exactly one file, and validates the filename the client sent
(not one the multipart parser has cut down)."""

from __future__ import annotations

import asyncio
import inspect

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("multipart")
from fastapi.testclient import TestClient  # noqa: E402

from upload_sentinel.server import create_app  # noqa: E402

POLICY = """
version: "1"
rules:
  extensions:
    allowed: [".pdf"]
  file_size:
    max: "1KB"
"""
PDF = b"%PDF-1.4\n%%EOF\n"


@pytest.fixture
def policy_path(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text(POLICY)
    return p


def test_an_unauthenticated_upload_is_refused_before_its_body_is_read(policy_path):
    app = create_app(policy_path, api_key="s3cret")
    read, sent = [], []

    async def receive():
        read.append(True)
        return {"type": "http.request", "body": b"x" * 1000, "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": "/v1/validate", "raw_path": b"/v1/validate",
        "query_string": b"", "root_path": "", "server": ("test", 80), "client": ("c", 1),
        "headers": [(b"content-type", b"multipart/form-data; boundary=x"),
                    (b"content-length", b"1000")],
    }  # fmt: skip
    asyncio.run(app(scope, receive, send))
    assert sent[0]["status"] == 401
    assert read == []


def test_the_key_still_lets_a_request_through(policy_path):
    client = TestClient(create_app(policy_path, api_key="s3cret"))
    r = client.post(
        "/v1/validate", files={"file": ("a.pdf", PDF, "application/pdf")},
        headers={"X-API-Key": "s3cret"},
    )  # fmt: skip
    assert r.status_code == 200 and r.json()["passed"]
    assert client.get("/healthz").status_code == 200


def test_healthz_runs_on_the_event_loop(policy_path):
    app = create_app(policy_path)
    endpoint = next(r.endpoint for r in app.routes if getattr(r, "path", "") == "/healthz")
    assert inspect.iscoroutinefunction(endpoint)


def test_two_files_are_refused(policy_path):
    client = TestClient(create_app(policy_path))
    files = [
        ("file", ("a.pdf", PDF, "application/pdf")),
        ("file", ("b.pdf", PDF, "application/pdf")),
    ]
    assert client.post("/v1/validate", files=files).status_code == 422


def test_the_filename_is_checked_as_the_client_sent_it(policy_path):
    client = TestClient(create_app(policy_path))
    body = (
        b'--b\r\nContent-Disposition: form-data; name="file"; '
        b'filename="C:\\\\x\\\\..\\\\..\\\\a.pdf"\r\nContent-Type: application/pdf\r\n\r\n'
        + PDF
        + b"\r\n--b--\r\n"
    )
    r = client.post(
        "/v1/validate", content=body, headers={"Content-Type": "multipart/form-data; boundary=b"}
    )
    report = r.json()
    assert r.status_code == 200 and not report["passed"]
    assert "\\" in report["filename"]


def _post_disposition(client, disposition: bytes):
    body = (
        b"--b\r\nContent-Disposition: " + disposition + b"\r\nContent-Type: application/pdf"
        b"\r\n\r\n" + PDF + b"\r\n--b--\r\n"
    )
    return client.post(
        "/v1/validate", content=body, headers={"Content-Type": "multipart/form-data; boundary=b"}
    )


@pytest.mark.parametrize(
    ("sent", "checked"),
    [
        (b"\\\\\\\\srv\\share\\..\\a.pdf", "\\\\\\\\srv\\share\\..\\a.pdf"),  # UNC
        (b"C:\\x\\a.pdf", "C:\\x\\a.pdf"),  # drive path
        (b"..\\..\\a.pdf", "..\\..\\a.pdf"),
        (b"../../a.pdf", "../../a.pdf"),
    ],
)
def test_paths_in_the_sent_filename_are_checked(policy_path, sent, checked):
    r = _post_disposition(
        TestClient(create_app(policy_path)), b'form-data; name="file"; filename="' + sent + b'"'
    )
    report = r.json()
    assert r.status_code == 200 and not report["passed"]
    assert report["filename"] == checked


@pytest.mark.parametrize(
    "disposition",
    [
        b'form-data; name="file"; filename="a.pdf"; filename="a.php"',
        b'form-data; name="file"; filename="a.pdf"; FILENAME="a.php"',
        b'form-data; name="file"; filename="a.pdf"; filename*=UTF-8\'\'a.php',
    ],
)
def test_a_part_with_more_than_one_filename_is_refused(policy_path, disposition):
    assert _post_disposition(TestClient(create_app(policy_path)), disposition).status_code == 422


@pytest.mark.parametrize(
    ("disposition", "checked"),
    [
        (b'form-data; name="file"; x="y;filename=a.pdf;"; filename="a.php"', "a.php"),
        (b'form-data; name="file"; filename="a;b.php"', "a;b.php"),
    ],
)
def test_a_semicolon_in_quotes_does_not_end_a_parameter(policy_path, disposition, checked):
    r = _post_disposition(TestClient(create_app(policy_path)), disposition)
    assert r.status_code == 200 and r.json()["filename"] == checked and not r.json()["passed"]


@pytest.mark.parametrize(
    "shape",
    [
        lambda n: 'filename="' + "\\\\a" * n,
        lambda n: ";filename " * n,
        lambda n: 'filename="' + "a" * n,
        lambda n: 'x="' + '\\"' * n,
        lambda n: '";' * n,
        lambda n: "filename=a;" * n,
    ],
)
def test_reading_the_sent_filename_is_linear(shape):
    import time

    from upload_sentinel.server import _filename_params

    def cpu(text: str) -> float:
        start = time.process_time()
        for _ in range(5):
            _filename_params(text)
        return time.process_time() - start

    assert cpu(shape(400_000)) < 3 * max(cpu(shape(200_000)), 0.1)
