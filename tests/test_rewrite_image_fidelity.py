"""rewrite_image keeps what is part of the picture (a palette's alpha table, the orientation a
camera recorded) and drops the rest, without extra copies of the pixels and without writing
TIFFs uncompressed."""

from __future__ import annotations

import io

import pytest

Image = pytest.importorskip("PIL.Image")
from upload_sentinel.sanitizers.image import rewrite_image  # noqa: E402


def _save(im, fmt: str, **kw) -> bytes:
    out = io.BytesIO()
    im.save(out, fmt, **kw)
    return out.getvalue()


def test_a_quantised_png_keeps_its_alpha():
    grad = Image.linear_gradient("L").resize((64, 64))
    rgba = Image.merge("RGB", (grad, grad.rotate(90), grad.rotate(180)))
    rgba.putalpha(grad)
    data = _save(rgba.quantize(64), "PNG")
    out = Image.open(io.BytesIO(rewrite_image(data)))
    assert out.mode == "P"
    assert out.convert("RGBA").getchannel("A").getextrema() == (
        Image.open(io.BytesIO(data)).convert("RGBA").getchannel("A").getextrema()
    )


def test_the_exif_orientation_is_applied_and_dropped():
    exif = Image.Exif()
    exif[0x0112] = 6  # rotate 90 degrees to display
    data = _save(Image.new("RGB", (40, 20)), "JPEG", exif=exif.tobytes())
    out = Image.open(io.BytesIO(rewrite_image(data)))
    assert out.size == (20, 40)
    assert 0x0112 not in out.getexif()


def test_a_tiff_stays_compressed():
    data = _save(Image.new("RGB", (1000, 1000)), "TIFF", compression="tiff_adobe_deflate")
    out = rewrite_image(data)
    assert len(out) < 100_000  # the raw pixels are 3 MB
    assert Image.open(io.BytesIO(out)).info.get("compression") != "raw"


def test_metadata_is_dropped():
    exif = Image.Exif()
    exif[0x010F] = "SECRET-CAMERA"
    data = _save(Image.new("RGB", (8, 8)), "JPEG", exif=exif.tobytes(), comment=b"SECRET")
    assert b"SECRET" not in rewrite_image(data)
