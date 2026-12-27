"""The service reads a part's filename as UTF-8, as clients send it, so every filename check
sees the characters the uploader's application sees. A name that is not UTF-8 is refused."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("multipart")
from fastapi.testclient import TestClient  # noqa: E402

from upload_sentinel import UploadSentinel  # noqa: E402
from upload_sentinel.server import create_app  # noqa: E402


@pytest.fixture
def client(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text('version: "1"\nrules: {}\n')
    return TestClient(create_app(policy))


def post(client, raw_name: bytes):
    body = (
        b'--XX\r\nContent-Disposition: form-data; name="file"; filename="'
        + raw_name
        + b'"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XX--\r\n'
    )
    headers = {"Content-Type": "multipart/form-data; boundary=XX"}
    return client.post("/v1/validate", content=body, headers=headers)


@pytest.mark.parametrize(
    "name",
    ["caf\u00e9.txt", "\u5199\u771f.txt", "a\ufeffb.txt", "a\ufff9b.txt", "a\u08e2b.txt", "a.txt"],
)
def test_the_service_and_the_library_read_the_same_name(client, name):
    answer = post(client, name.encode("utf-8")).json()
    assert answer["filename"] == name
    library = UploadSentinel().validate_bytes(b"hello", name).to_dict()
    assert answer == library


@pytest.mark.parametrize("raw", [b"caf\xe9.txt", b"a\xff.txt", b"a\xc3.txt", b"\xed\xa0\x80.txt"])
def test_a_name_that_is_not_utf8_is_refused(client, raw):
    answer = post(client, raw)
    assert answer.status_code == 422
    assert "UTF-8" in answer.json()["detail"]
