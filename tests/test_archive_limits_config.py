"""The archive limits can be set per upload feature (ASVS 5.1.1, 5.2.3)."""

from __future__ import annotations

import io
import zipfile

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy


def z(*entries: tuple[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


def _failed(s, data):
    return {f.check for f in s.validate_bytes(data, "a.zip").findings if not f.passed}


def test_max_unpacked_size():
    data = z(("a.txt", b"x" * 2000))
    s = UploadSentinel(allowed_extensions=[".zip"], max_unpacked_size="1KB")
    assert "archive_size" in _failed(s, data)
    assert "archive_size" not in _failed(UploadSentinel(allowed_extensions=[".zip"]), data)


def test_max_compression_ratio():
    rows = b"".join(b"row %d,%d,ok\n" % (i % 97, i % 13) for i in range(5000))
    data = z(("a.txt", rows))  # about 17:1: over 10, under the default 100
    s = UploadSentinel(allowed_extensions=[".zip"], max_compression_ratio=10)
    assert "archive_bomb" in _failed(s, data)
    assert "archive_bomb" not in _failed(UploadSentinel(allowed_extensions=[".zip"]), data)


def test_max_archive_entries():
    data = z(*[(f"{i}.txt", b"x") for i in range(6)])
    s = UploadSentinel(allowed_extensions=[".zip"], max_archive_entries=5)
    assert "archive_entry_count" in _failed(s, data)


def test_max_archive_depth():
    data = z(("1.zip", z(("2.txt", b"x"))))
    s = UploadSentinel(allowed_extensions=[".zip"], max_archive_depth=1)
    assert "archive_nesting" in _failed(s, data)
    assert not _failed(UploadSentinel(allowed_extensions=[".zip"]), data)


@pytest.mark.parametrize(
    "kw",
    [
        {"max_unpacked_size": 0},
        {"max_unpacked_size": "lots"},
        {"max_compression_ratio": 0},
        {"max_compression_ratio": True},
        {"max_archive_entries": 0},
        {"max_archive_depth": 0},
        {"max_archive_depth": 2.5},
    ],
)
def test_bad_values_are_refused(kw):
    with pytest.raises(ValueError):
        UploadSentinel(**kw)


def test_policy_options_round_trip(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(
        "version: '1'\nrules:\n  content:\n    max_unpacked_size: 1KB\n"
        "    max_compression_ratio: 10\n    max_archive_entries: 5\n    max_archive_depth: 1\n"
    )
    policy = Policy.load(p)
    c = policy.to_dict()["rules"]["content"]
    assert (
        c["max_unpacked_size"],
        c["max_compression_ratio"],
        c["max_archive_entries"],
        c["max_archive_depth"],
    ) == ("1KB", 10, 5, 1)
    s = UploadSentinel.from_policy(policy)
    assert "archive_size" in _failed(s, z(("a.txt", b"x" * 2000)))


def test_policy_rejects_a_bad_value(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("version: '1'\nrules:\n  content:\n    max_archive_depth: 0\n")
    with pytest.raises(ValueError, match="max_archive_depth"):
        Policy.load(p)
