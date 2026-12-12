"""An opt-in cache reuses the local checks' findings for an upload seen before.

The key is the file's bytes, name and declared content type; the malware scan always runs."""

from __future__ import annotations

import threading

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.models import UploadInput


class Counting:
    """A local check that counts its calls."""

    def __init__(self) -> None:
        self.calls = 0

    def validate(self, upload):
        self.calls += 1
        return []


def with_counter(**options) -> tuple[UploadSentinel, Counting]:
    s = UploadSentinel(allowed_extensions=[".txt", ".php"], **options)
    counter = Counting()
    s._validators.insert(0, counter)
    return s, counter


def test_off_by_default():
    s, counter = with_counter()
    s.validate_bytes(b"hello", "a.txt")
    s.validate_bytes(b"hello", "a.txt")
    assert counter.calls == 2


def test_the_same_upload_is_checked_once():
    s, counter = with_counter(cache_size=10)
    first = s.validate_bytes(b"hello", "a.txt")
    second = s.validate_bytes(b"hello", "a.txt")
    assert counter.calls == 1
    assert first.findings == second.findings


@pytest.mark.parametrize(
    "other",
    [("hellO", "a.txt", None), ("hello", "b.txt", None), ("hello", "a.txt", "text/plain")],
)
def test_bytes_name_and_content_type_are_all_part_of_the_key(other):
    s, counter = with_counter(cache_size=10)
    s.validate_bytes(b"hello", "a.txt")
    data, name, ctype = other
    s.validate_bytes(data.encode(), name, ctype)
    assert counter.calls == 2


def test_the_findings_handed_out_cannot_change_the_cache():
    s, _ = with_counter(cache_size=10)
    first = s.validate_bytes(b"<?php x();", "a.php")
    first.findings[0].passed = not first.findings[0].passed
    first.findings.clear()
    second = s.validate_bytes(b"<?php x();", "a.php")
    fresh = UploadSentinel(allowed_extensions=[".txt", ".php"]).validate_bytes(
        b"<?php x();", "a.php"
    )
    assert second.findings == fresh.findings


def test_the_oldest_entry_goes_first():
    s, counter = with_counter(cache_size=2)
    for data in (b"a", b"b", b"c", b"a"):
        s.validate_bytes(data, "a.txt")
    assert counter.calls == 4  # "a" was evicted by "c"


def test_the_malware_scan_runs_every_time():
    scans = []

    class Scanner:
        def scan(self, data: bytes) -> list[str]:
            scans.append(data)
            return ["Late-Signature"] if len(scans) > 1 else []

    s = UploadSentinel(allowed_extensions=[".txt"], scanner=Scanner(), cache_size=10)
    assert s.validate_bytes(b"hello", "a.txt").passed
    assert not s.validate_bytes(b"hello", "a.txt").passed  # a new signature still counts
    assert len(scans) == 2


def test_a_partial_upload_is_never_cached():
    s, counter = with_counter(cache_size=10)
    upload = UploadInput(filename="a.txt", data=b"hel", content_type=None, size=5)
    assert upload.truncated
    s.validate_upload(upload)
    s.validate_upload(upload)
    assert counter.calls == 2


@pytest.mark.parametrize("size", [-1, 1.5, "10"])
def test_a_bad_size_is_refused(size):
    with pytest.raises((ValueError, TypeError)):
        UploadSentinel(cache_size=size)


def test_safe_from_several_threads():
    s, _ = with_counter(cache_size=50)
    errors = []

    def work(n: int) -> None:
        try:
            for i in range(200):
                s.validate_bytes(b"x%d" % ((i * n) % 80), "a.txt")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(1, 9)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


class LongMessage:
    """A local check whose finding quotes a lot of text."""

    def validate(self, upload):
        from upload_sentinel.models import ValidationFinding, ValidationSeverity

        return [ValidationFinding("long", ValidationSeverity.INFO, "m" * 100_000, "ref", True)]


def test_a_result_with_very_long_messages_is_not_stored():
    s, counter = with_counter(cache_size=10)
    s._validators.append(LongMessage())
    name = "x.txt"
    s.validate_bytes(b"hello", name)
    s.validate_bytes(b"hello", name)
    assert counter.calls == 2


def test_the_cache_stays_within_its_memory_budget():
    from upload_sentinel import core
    from upload_sentinel.models import ValidationFinding, ValidationSeverity

    cache = core._ResultCache(100_000)
    finding = ValidationFinding("x", ValidationSeverity.INFO, "m" * 60_000, "ref", True)
    for i in range(600):  # about 36 MB of text in all
        cache.put(i.to_bytes(4, "little"), [finding])
    assert cache.stored_bytes <= core.CACHE_MAX_BYTES_TOTAL
    assert 0 < len(cache) < 600
    assert cache.get((599).to_bytes(4, "little")) is not None  # the newest is kept
    assert cache.get((0).to_bytes(4, "little")) is None  # the oldest went first
