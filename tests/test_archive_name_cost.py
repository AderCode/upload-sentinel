"""Entry names cost memory and message space in proportion to themselves, not multiplied.

A nested archive's entries are shown as "outer!inner", so one long outer name repeated for
every inner entry used to cost gigabytes; labels are now built only for the names a message
shows, and every quoted name is cut short.
"""

from __future__ import annotations

import io
import tracemalloc
import zipfile

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".zip"])


def z(*entries: tuple[str, bytes], deflate: bool = True) -> bytes:
    b = io.BytesIO()
    mode = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
    with zipfile.ZipFile(b, "w", mode) as f:
        for name, data in entries:
            f.writestr(name, data)
    return b.getvalue()


def _failed(result):
    return {f.check for f in result.findings if not f.passed}


def test_long_outer_name_times_many_inner_entries_stays_small():
    inner = z(*((f"{i}.txt", b"") for i in range(2000)))
    data = z(("n" * 60_000, inner))
    tracemalloc.start()
    try:
        S.validate_bytes(data, "a.zip")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    # about 1 MiB now; it was over 100 MiB when every inner entry carried the outer name
    assert peak < 16 * len(data) + (4 << 20), peak


def test_messages_quote_at_most_a_bounded_part_of_a_name():
    inner = z(("x" * 50_000 + ".php", b"<?php"))
    data = z(("y" * 50_000 + ".zip", inner))
    result = S.validate_bytes(data, "a.zip")
    finding = next(f for f in result.findings if f.check == "archive_dangerous_contents")
    assert not finding.passed
    assert len(finding.message) < 1000
    assert "more characters" in finding.message


def test_short_names_are_shown_whole():
    data = z(("inner.zip", z(("../../evil.php", b"x"))))
    result = S.validate_bytes(data, "a.zip")
    finding = next(f for f in result.findings if f.check == "archive_path_traversal")
    assert "inner.zip!../../evil.php" in finding.message


def test_no_level_is_opened_once_the_entry_count_is_broken():
    # Both nested archives are queued while the count is still within the limit; the first
    # breaks it, so the second (cut off, which would fail integrity) is never opened.
    many = z(*((f"{i}.txt", b"x") for i in range(5)))
    broken = z(("a.txt", b"hello"))[:-10]
    data = z(("a.zip", many), ("b.zip", broken), deflate=False)
    s = UploadSentinel(allowed_extensions=[".zip"], max_archive_entries=3)
    failed = _failed(s.validate_bytes(data, "a.zip"))
    assert "archive_entry_count" in failed
    assert "archive_integrity" not in failed
