"""Embedded code in image data: the byte patterns of spec/SPEC.md §4.6 (Image).

Pattern matching on raw bytes, not parsing: it finds the usual markers of script or
server-side code placed in an image's metadata, palette or trailing data.
"""

from __future__ import annotations

import re

from upload_sentinel import _spec

_RULES = _spec.rules()
_PATTERNS = [
    (p["pattern"].encode("ascii"), p["description"]) for p in _RULES["image_embedded_patterns"]
]
_SHORT = _RULES["image_embedded_short_tags"]
# A short tag, then a run of printable bytes: code follows a real tag, while the two or three
# bytes of a tag alone turn up by chance in compressed pixel data. Each tag is tried once and
# reads a bounded run, so the scan is linear.
_SHORT_TAG = re.compile(
    b"(?:"
    + b"|".join(re.escape(t.encode("ascii")) for t in _SHORT["tags"])
    + rb")[\t\n\r\x20-\x7e]{"
    + str(int(_SHORT["printable_run"])).encode()
    + b"}"
)


def embedded_content(data: bytes) -> list[str]:
    """The description of each embedded-code pattern in ``data``, in the spec's order."""
    lowered = data.lower()  # bytes.lower() is ASCII-only
    found = [desc for pattern, desc in _PATTERNS if pattern in lowered]
    if _SHORT_TAG.search(data):
        found.append(str(_SHORT["description"]))
    return found
