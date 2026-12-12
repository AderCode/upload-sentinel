"""The embedded-code patterns in images are long enough not to occur by chance in compressed
pixel data: ordinary photos pass, while real markers still fail."""

from __future__ import annotations

import io
import random

import pytest

from upload_sentinel import UploadSentinel

S = UploadSentinel(allowed_extensions=[".jpg", ".png"])


def test_noisy_photos_do_not_match_a_pattern():
    image = pytest.importorskip("PIL.Image")
    rng = random.Random(5)  # noqa: S311
    for _ in range(20):
        raw = bytes(rng.getrandbits(8) for _ in range(300 * 300 * 3))
        out = io.BytesIO()
        image.frombytes("RGB", (300, 300), raw).save(out, format="JPEG", quality=92)
        result = S.validate_bytes(out.getvalue(), "photo.jpg")
        assert "image_embedded_content" not in {f.check for f in result.failed_checks}


@pytest.mark.parametrize("marker", [b"<?php system($_GET[0]); ?>", b'<!--#exec cmd="id" -->'])
def test_real_markers_still_fail(marker):
    png = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000")
    result = S.validate_bytes(png + marker, "a.png")
    assert "image_embedded_content" in {f.check for f in result.failed_checks}
