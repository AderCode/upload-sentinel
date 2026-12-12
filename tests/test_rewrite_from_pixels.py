"""rewrite_image builds the output from the decoded pixels alone, so no comment or metadata
block of the original survives, and it opens only the image formats the library checks."""

from __future__ import annotations

import io

import pytest

PIL = pytest.importorskip("PIL")
from PIL import Image, PngImagePlugin  # noqa: E402

from upload_sentinel.sanitizers.image import rewrite_image  # noqa: E402

PAYLOAD = b"<script>alert(document.domain)</script>"


def _save(img, fmt: str, **kw) -> bytes:
    out = io.BytesIO()
    img.save(out, format=fmt, **kw)
    return out.getvalue()


def _png_with_text() -> bytes:
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", PAYLOAD.decode())
    return _save(Image.new("RGB", (8, 8)), "PNG", pnginfo=info)


@pytest.mark.parametrize(
    "data",
    [
        _save(Image.new("RGB", (8, 8)), "JPEG", comment=PAYLOAD),
        _save(Image.new("RGB", (8, 8)), "JPEG", exif=b"Exif\0\0" + PAYLOAD),
        _save(Image.new("P", (8, 8)), "GIF", comment=PAYLOAD),
        _png_with_text(),
        _save(Image.new("RGB", (8, 8)), "TIFF", description=PAYLOAD.decode()),
        _save(Image.new("RGB", (8, 8)), "WEBP", xmp=PAYLOAD),
    ],
)
def test_no_comment_or_metadata_survives(data):
    assert PAYLOAD in data
    assert PAYLOAD not in rewrite_image(data)


def test_pixels_palette_and_transparency_are_kept():
    img = Image.new("P", (4, 4), 3)
    img.putpalette([0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255] + [0] * 756)
    out = Image.open(io.BytesIO(rewrite_image(_save(img, "PNG", transparency=0))))
    assert out.size == (4, 4) and out.getpixel((0, 0)) == 3
    assert out.getpalette()[9:12] == [0, 0, 255]
    assert out.info.get("transparency") == 0


def test_formats_outside_the_list_are_not_opened():
    eps = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 1 1\nshowpage\n"
    with pytest.raises(ValueError):
        rewrite_image(eps)
