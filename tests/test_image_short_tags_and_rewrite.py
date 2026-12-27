"""Images: short PHP tags count as embedded code, and a rewritten image is scanned again."""

from __future__ import annotations

import io
import random

import pytest

from tests.timing import assert_proportional
from upload_sentinel import UploadSentinel
from upload_sentinel.validators.image_embedded import embedded_content

S = UploadSentinel(allowed_extensions=[".gif", ".png", ".jpg"])
GIF = b"GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"


def embedded(data: bytes, name: str = "a.gif") -> bool:
    return "image_embedded_content" in {f.check for f in S.validate_bytes(data, name).failed_checks}


@pytest.mark.parametrize(
    "code",
    [
        b"<?=`$_GET[0]`;?>padding",
        b"<?=$_GET[0]($_POST[1]);?>",
        b"<? system($_GET[0]); ?>",
        b"<?\nsystem($_GET[0]);\n?>",
        b"<?\techo shell_exec($_GET[0]);",
    ],
)
def test_short_tags_with_code_fail(code: bytes) -> None:
    assert embedded(GIF + code)
    assert embedded(GIF[:-1] + b"\x00" * 40 + code + b"\x00" * 40)


@pytest.mark.parametrize(
    "data",
    [
        b"<?=\x00\x01\x02 binary after the tag",
        b"<?= short ?>\xff",  # fewer than 16 printable bytes follow
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>',
        b'<?xml version="1.0" encoding="UTF-8"?>',
        b"a <? b",
    ],
)
def test_other_bytes_after_a_tag_do_not_match(data: bytes) -> None:
    assert not embedded(GIF + data)


def test_random_data_does_not_match() -> None:
    rng = random.Random(7)  # noqa: S311
    assert embedded_content(rng.randbytes(8 * 1024 * 1024)) == []


@pytest.mark.parametrize("fmt", ["PNG", "GIF"])
def test_rewrite_refuses_an_image_whose_output_still_matches(fmt: str) -> None:
    image = pytest.importorskip("PIL.Image")
    from upload_sentinel.sanitizers.image import rewrite_image

    for code in (b"<?php eval($_GET[1]);?>", b"<?=`$_GET[0]`;?>0123456789"):
        img = image.new("P", (8, 8))
        img.putpalette(code + bytes(768 - len(code)))
        img.putdata(list(range(64)))  # every palette entry that holds the bytes is in use
        out = io.BytesIO()
        img.save(out, fmt)
        with pytest.raises(ValueError, match="still holds"):
            rewrite_image(out.getvalue())
    plain = io.BytesIO()
    image.new("P", (8, 8)).save(plain, fmt)
    assert rewrite_image(plain.getvalue())


@pytest.mark.parametrize("unit", [b"<?=" + b"a" * 15 + b"\x00", b"<? ", b"<?=", b"<?"])
def test_time_is_proportional_to_the_data(unit: bytes) -> None:
    assert_proportional(lambda n: embedded_content(unit * n), 200_000, 400_000)
