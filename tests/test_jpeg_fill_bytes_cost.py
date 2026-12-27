"""A JPEG marker may be preceded by any number of FF fill bytes: crossing them costs one step,
and the header is read the same as before."""

from __future__ import annotations

from tests.timing import assert_quick
from upload_sentinel.validators.image_header import image_size

SOF = b"\xff\xc0\x00\x0b\x08\x00\x02\x00\x03\x01\x01\x11\x00"
SOS = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\xff\xd9"


def test_fill_bytes_before_a_marker_are_skipped() -> None:
    assert image_size(".jpg", b"\xff\xd8" + SOF + SOS) == (3, 2)
    assert image_size(".jpg", b"\xff\xd8" + b"\xff" * 5 + SOF[1:] + b"\xff" * 9 + SOS[1:]) == (3, 2)
    assert image_size(".jpg", b"\xff\xd8" + b"\xff" * 50) is None  # fill bytes to the end
    assert image_size(".jpg", b"\xff\xd8\x00" + SOF + SOS) is None  # not a marker


def test_a_file_of_fill_bytes_is_quick() -> None:
    data = b"\xff\xd8" + b"\xff" * (10 * 1024 * 1024)
    assert_quick(image_size, ".jpg", data, limit=0.5)
