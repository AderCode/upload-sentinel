"""Image rewriting — OWASP: "rewrite images to remove embedded malicious content".

Requires Pillow (``pip install upload-sentinel[image]``).
"""

from __future__ import annotations

import io


def rewrite_image(data: bytes) -> bytes:
    """Decode and re-encode an image, dropping metadata and any trailing/embedded data.

    Returns the clean bytes in the image's original format. Raises ``ImportError``
    if Pillow is missing and ``ValueError`` if the data isn't a decodable image.
    """
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as img:
            fmt = img.format
            if fmt is None:
                raise ValueError("Unrecognised image format")
            img.load()
            out = io.BytesIO()
            img.save(out, format=fmt)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Image could not be decoded and re-encoded: {e}") from e
    return out.getvalue()
