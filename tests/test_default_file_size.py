"""The size check is always on, with a 10 MB default (ASVS 5.2.1)."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.policy import Policy

TEN_MB = 10 * 1024 * 1024


def _failed(result, check):
    return [f for f in result.findings if f.check == check and not f.passed]


def test_default_sentinel_rejects_a_file_over_ten_megabytes():
    result = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(
        b"x" * (TEN_MB + 1), "a.txt"
    )
    assert not result.passed
    assert _failed(result, "file_size")


def test_default_sentinel_accepts_exactly_ten_megabytes():
    result = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"x" * TEN_MB, "a.txt")
    assert not _failed(result, "file_size")


def test_default_sentinel_rejects_an_empty_file():
    result = UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"", "a.txt")
    assert _failed(result, "file_size_empty")


def test_none_is_refused_rather_than_silently_meaning_no_limit():
    with pytest.raises(ValueError, match="max_file_size"):
        UploadSentinel(max_file_size=None)  # type: ignore[arg-type]


def test_a_larger_limit_can_still_be_set():
    s = UploadSentinel(allowed_extensions=[".txt"], max_file_size="20MB")
    assert not _failed(s.validate_bytes(b"x" * (TEN_MB + 1), "a.txt"), "file_size")


def test_validate_path_reads_no_more_than_the_default(tmp_path):
    p = tmp_path / "big.txt"
    p.write_bytes(b"x" * (TEN_MB + 5))
    s = UploadSentinel(allowed_extensions=[".txt"])
    result = s.validate(p)
    assert _failed(result, "file_size")
    assert UploadInput.from_path(p).size == TEN_MB + 5
    assert len(UploadInput.from_path(p).data) == TEN_MB


@pytest.mark.parametrize(
    "text",
    [
        "version: '1'\nrules: {}\n",
        "version: '1'\nrules:\n  file_size:\n",
        "version: '1'\nrules:\n  file_size: {max: null}\n",
    ],
)
def test_policy_without_a_size_gets_the_default(tmp_path, text):
    p = tmp_path / "p.yaml"
    p.write_text(text)
    policy = Policy.load(p)
    assert policy.max_file_size == TEN_MB
    assert policy.to_dict()["rules"]["file_size"] == {"max": TEN_MB}
    s = UploadSentinel.from_policy(policy)
    assert _failed(s.validate_bytes(b"x" * (TEN_MB + 1), "a.txt"), "file_size")
