"""Image rewriting — OWASP: "rewrite images to remove embedded malicious content".

Requires Pillow (``pip install upload-sentinel[image]``).
"""

from __future__ import annotations

import io

from upload_sentinel import _spec
from upload_sentinel.validators.image_embedded import embedded_content

MAX_IMAGE_PIXELS: int = _spec.rules()["limits"]["default_max_image_pixels"]
# The formats the pixel limit reads a header for; nothing else is decoded.
_FORMATS = ("PNG", "GIF", "JPEG", "BMP", "WEBP", "TIFF")
_ORIENTATION = 0x0112  # the EXIF tag


def rewrite_image(data: bytes, max_pixels: int = MAX_IMAGE_PIXELS) -> bytes:
    """Decode and re-encode an image, dropping metadata and any trailing/embedded data.

    Returns the clean bytes in the image's original format: the first frame or page only,
    turned upright as its EXIF orientation says, without any metadata (the ICC colour profile
    included, so colours in another profile may shift). TIFF output is deflate-compressed.
    Raises ``ImportError`` if Pillow is missing and ``ValueError`` if the data isn't a
    decodable image, has more than ``max_pixels`` pixels, or still holds an embedded-code
    pattern after re-encoding (pixel and palette data are kept). The size is checked from the
    header, before decoding, without touching Pillow's process-wide ``Image.MAX_IMAGE_PIXELS``.
    """
    from PIL import Image, ImageOps

    try:
        with Image.open(io.BytesIO(data), formats=_FORMATS) as img:
            fmt = img.format
            if fmt is None:
                raise ValueError("Unrecognised image format")
            width, height = img.size  # from the header; nothing is decoded yet
            if width * height > max_pixels:
                raise ValueError(
                    f"Image is {width} x {height} pixels, over the limit of {max_pixels:,} pixels"
                )
            # A tiled TIFF is decoded a whole tile at a time, however small the image says it is.
            tags = getattr(img, "tag_v2", None)
            if fmt == "TIFF" and tags is not None:
                tile_w, tile_h = int(tags.get(322, 0)), int(tags.get(323, 0))
                if tile_w * tile_h > max_pixels:
                    raise ValueError(
                        f"Image has {tile_w} x {tile_h} pixel tiles, over the limit of "
                        f"{max_pixels:,} pixels"
                    )
            img.load()
            # The pixels, turned upright as the EXIF orientation says (the orientation tag is
            # dropped below with the rest of the metadata), in a new plain image: none of the
            # original's file object (EXIF, XMP, ICC profile, comments, text chunks) comes with
            # it. Only the first frame or page is kept.
            if img.getexif().get(_ORIENTATION, 1) != 1:
                clean = ImageOps.exif_transpose(img)  # a turned copy
            else:
                # The decoded pixels themselves, in a plain image (no copy is made); closing the
                # source below does not free them while this image holds them.
                clean = img._new(img.im)
            transparency = img.info.get("transparency")
        # The source is closed here, so its pixels are freed before the copy is encoded.
        clean.info = {}
        if isinstance(transparency, (int, tuple)):
            clean.info["transparency"] = transparency
        elif isinstance(transparency, bytes) and clean.mode == "P":
            # A palette image's alpha table (PNG tRNS): one alpha per palette entry.
            colours = len(clean.getpalette() or ()) // 3
            clean.info["transparency"] = transparency[: colours or len(transparency)]
        out = io.BytesIO()
        if fmt == "TIFF":
            clean.save(out, format=fmt, compression="tiff_deflate")  # lossless, any mode
        else:
            clean.save(out, format=fmt)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Image could not be decoded and re-encoded: {e}") from e
    clean_bytes = out.getvalue()
    # Pixels and palette entries are the image itself and are kept, so bytes placed there are
    # still in the output: it is scanned like an upload, and refused if a pattern remains.
    found = embedded_content(clean_bytes)
    if found:
        raise ValueError(f"The re-encoded image still holds embedded content: {found[0]}")
    return clean_bytes
