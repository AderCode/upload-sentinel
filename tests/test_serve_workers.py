"""serve --workers runs several processes, each with the same policy and key rules."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from upload_sentinel import cli


@pytest.fixture
def started(monkeypatch, tmp_path):
    uvicorn = pytest.importorskip("uvicorn")
    pytest.importorskip("fastapi")
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: calls.append((a, kw)))
    for name in ("UPLOAD_SENTINEL_API_KEY", "UPLOAD_SENTINEL_WORKERS"):
        monkeypatch.delenv(name, raising=False)
    from upload_sentinel import server

    for name in (server.SERVE_POLICY_ENV, server.SERVE_KEY_ENV_ENV):
        monkeypatch.delenv(name, raising=False)
    policy = tmp_path / "p.yaml"
    policy.write_text("version: '1'\n")

    def run(*args):
        result = CliRunner().invoke(cli.main, ["serve", "-p", str(policy), *args])
        return result, calls, policy

    return run


def test_one_worker_by_default(started):
    result, calls, _ = started()
    assert result.exit_code == 0
    ((args, kwargs),) = calls
    assert not isinstance(args[0], str) and "workers" not in kwargs


def test_several_workers_build_the_app_in_each_process(started, monkeypatch):
    import os

    from upload_sentinel import server

    result, calls, policy = started("--workers", "4", "--api-key-env", "MY_KEY")
    assert result.exit_code == 0
    ((args, kwargs),) = calls
    assert args == ("upload_sentinel.server:app_from_environment",)
    assert kwargs["factory"] is True and kwargs["workers"] == 4
    assert os.environ[server.SERVE_POLICY_ENV] == str(policy.resolve())
    assert os.environ[server.SERVE_KEY_ENV_ENV] == "MY_KEY"


def test_workers_from_the_environment(started, monkeypatch):
    monkeypatch.setenv("UPLOAD_SENTINEL_WORKERS", "3")
    result, calls, _ = started()
    assert result.exit_code == 0 and calls[0][1]["workers"] == 3


@pytest.mark.parametrize("n", ["0", "65", "two"])
def test_a_bad_worker_count_is_refused(started, n):
    result, calls, _ = started("--workers", n)
    assert result.exit_code != 0 and not calls


def test_the_key_rules_apply_with_several_workers(started):
    result, calls, _ = started("--workers", "2", "--host", "0.0.0.0")  # noqa: S104
    assert result.exit_code != 0 and not calls


def test_each_worker_app_requires_the_key(monkeypatch, tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from upload_sentinel import server

    policy = tmp_path / "p.yaml"
    policy.write_text("version: '1'\n")
    monkeypatch.setenv(server.SERVE_POLICY_ENV, str(policy))
    monkeypatch.setenv(server.SERVE_KEY_ENV_ENV, "MY_KEY")
    monkeypatch.setenv("MY_KEY", "s3cret")
    client = TestClient(server.app_from_environment())
    files = {"file": ("a.txt", b"hello", "text/plain")}
    assert client.post("/v1/validate", files=files).status_code == 401
    ok = client.post("/v1/validate", files=files, headers={"X-API-Key": "s3cret"})
    assert ok.status_code == 200


def test_the_cache_size_reaches_every_worker(started):
    import os

    from upload_sentinel import server

    result, calls, _ = started("--workers", "2", "--cache-size", "500")
    assert result.exit_code == 0 and calls
    assert os.environ[server.SERVE_CACHE_ENV] == "500"


def test_the_cache_size_reaches_a_single_process(started, monkeypatch):
    from upload_sentinel import server

    seen = {}
    real = server.create_app

    def spy(*args, **kwargs):
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(server, "create_app", spy)
    result, calls, _ = started("--cache-size", "7")
    assert result.exit_code == 0 and seen["cache_size"] == 7


@pytest.mark.parametrize("n", ["-1", "lots"])
def test_a_bad_cache_size_is_refused(started, n):
    result, calls, _ = started("--cache-size", n)
    assert result.exit_code != 0 and not calls
