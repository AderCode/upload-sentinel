"""Image rewriting — OWASP: "rewrite images to remove embedded malicious content".

Requires Pillow (``pip install upload-sentinel[image]``).
"""

from __future__ import annotations

import io

from upload_sentinel import _spec

MAX_IMAGE_PIXELS: int = _spec.rules()["limits"]["default_max_image_pixels"]


def rewrite_image(data: bytes, max_pixels: int = MAX_IMAGE_PIXELS) -> bytes:
    """Decode and re-encode an image, dropping metadata and any trailing/embedded data.

    Returns the clean bytes in the image's original format. Raises ``ImportError``
    if Pillow is missing and ``ValueError`` if the data isn't a decodable image or has more
    than ``max_pixels`` pixels. The size is checked from the header, before decoding, without
    touching Pillow's process-wide ``Image.MAX_IMAGE_PIXELS``.
    """
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as img:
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
            out = io.BytesIO()
            img.save(out, format=fmt)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Image could not be decoded and re-encoded: {e}") from e
    return out.getvalue()
