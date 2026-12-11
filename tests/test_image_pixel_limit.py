"""The image pixel limit (ASVS 5.2.6): on by default at 50 megapixels, read from the header.

The hostile input is a tiny file whose header claims an enormous image: it must fail before
anything decodes it, both in the content check and in the optional rewrite. An image whose header
cannot be read fails too (fail closed). See docs/design/image-pixel-limits.md.
"""

from __future__ import annotations

import io
import struct
import zlib

import pytest

from upload_sentinel import Policy, UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.validators.content import ContentValidator


def png(w: int, h: int) -> bytes:
    body = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", 13) + b"IHDR" + body + struct.pack(">I", zlib.crc32(b"IHDR" + body))
    return b"\x89PNG\r\n\x1a\n" + ihdr


def dimensions(findings) -> list[tuple[bool, str]]:
    return [(f.passed, f.severity.value) for f in findings if f.check == "image_dimensions"]


def check(data: bytes, name: str = "a.png", **kw):
    return ContentValidator(**kw).validate(UploadInput(name, data))


class TestDefault:
    def test_a_tiny_file_claiming_gigapixels_fails(self):
        data = png(60000, 60000)
        assert len(data) < 40
        result = UploadSentinel(allowed_extensions=[".png"]).validate_bytes(data, "a.png")
        assert not result.passed
        assert dimensions(result.findings) == [(False, "high")]

    def test_the_default_is_50_megapixels(self):
        assert dimensions(check(png(10000, 5000))) == [(True, "info")]  # exactly 50 MP
        assert dimensions(check(png(10001, 5000))) == [(False, "high")]  # one row over

    def test_a_48_megapixel_photo_passes(self):
        assert dimensions(check(png(8000, 6000))) == [(True, "info")]

    def test_an_unreadable_header_fails_closed(self):
        assert dimensions(check(b"\x89PNG\r\n\x1a\n" + b"\0" * 30)) == [(False, "high")]

    def test_every_image_extension_is_checked(self):
        for ext in (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff"):
            assert dimensions(check(b"not an image", f"a{ext}")) == [(False, "high")], ext

    def test_other_files_are_not_checked(self):
        assert dimensions(check(png(60000, 60000), "a.txt")) == []


class TestLimit:
    @pytest.mark.parametrize(("w", "h", "ok"), [(10, 10, True), (10, 11, False), (1, 100, True)])
    def test_a_custom_limit(self, w, h, ok):
        assert dimensions(check(png(w, h), max_image_pixels=100)) == [
            (True, "info") if ok else (False, "high")
        ]

    def test_the_library_passes_its_limit_on(self):
        sentinel = UploadSentinel(allowed_extensions=[".png"], max_image_pixels=100)
        assert not sentinel.validate_bytes(png(11, 10), "a.png").passed

    @pytest.mark.parametrize("bad", [0, -1, True, 1.5, "50MP", None])
    def test_bad_limits_are_refused(self, bad):
        with pytest.raises(ValueError):
            ContentValidator(max_image_pixels=bad)


class TestPolicy:
    def test_default_and_round_trip(self):
        assert Policy.from_yaml("version: '1'").max_image_pixels == 50_000_000
        p = Policy.from_yaml("rules:\n  content:\n    max_image_pixels: 100\n")
        assert p.max_image_pixels == 100
        assert Policy._from_dict(p.to_dict()).max_image_pixels == 100

    def test_the_policy_limit_is_used(self):
        p = Policy.from_yaml(
            "rules:\n  extensions:\n    allowed: [.png]\n  content:\n    max_image_pixels: 100\n"
        )
        assert not UploadSentinel.from_policy(p).validate_bytes(png(11, 10), "a.png").passed

    @pytest.mark.parametrize(
        "bad", ["0", "-1", "true", "1.5", "'50MP'", "null", "9223372036854775808"]
    )
    def test_bad_values_are_refused(self, bad):
        with pytest.raises(ValueError):
            Policy.from_yaml(f"rules:\n  content:\n    max_image_pixels: {bad}\n")

    def test_content_checks_off_means_no_pixel_check(self):
        p = Policy.from_yaml(
            "rules:\n  extensions:\n    allowed: [.png]\n  content:\n    check: false\n"
        )
        result = UploadSentinel.from_policy(p).validate_bytes(png(60000, 60000), "a.png")
        assert dimensions(result.findings) == []


class TestRewrite:
    def test_an_over_limit_image_is_never_handed_to_the_rewriter(self, monkeypatch):
        pytest.importorskip("PIL")
        import upload_sentinel.sanitizers.image as image

        def boom(*a, **kw):
            raise AssertionError("the rewriter must not see an over-limit image")

        monkeypatch.setattr(image, "rewrite_image", boom)
        findings = check(png(60000, 60000), rewrite_images=True)
        assert dimensions(findings) == [(False, "high")]
        assert not [f for f in findings if f.check == "image_rewrite"]

    def test_the_rewriter_refuses_before_decoding(self, monkeypatch):
        pil = pytest.importorskip("PIL.Image")
        from upload_sentinel.sanitizers.image import rewrite_image

        buf = io.BytesIO()
        pil.new("RGB", (20, 20)).save(buf, "PNG")

        def no_load(self):
            raise AssertionError("decoded an image over the limit")

        monkeypatch.setattr(pil.Image, "load", no_load)
        with pytest.raises(ValueError, match="pixel"):
            rewrite_image(buf.getvalue(), max_pixels=100)

    def test_an_image_within_the_limit_still_rewrites(self):
        pil = pytest.importorskip("PIL.Image")
        from upload_sentinel.sanitizers.image import rewrite_image

        buf = io.BytesIO()
        pil.new("RGB", (20, 20)).save(buf, "PNG")
        assert rewrite_image(buf.getvalue(), max_pixels=400)
