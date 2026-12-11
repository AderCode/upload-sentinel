"""Tests for content validation — OWASP File Content Validation."""

from __future__ import annotations

import io
import os
import struct
import zipfile

from upload_sentinel.models import UploadInput
from upload_sentinel.validators.content import ContentValidator


class TestArchiveChecks:
    def test_zip_bomb_detected(self, tmp_path):
        """Create a file with suspicious compression ratio."""
        zip_path = tmp_path / "bomb.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            # Write highly compressible data
            zf.writestr("big.txt", "A" * (10 * 1024 * 1024))

        validator = ContentValidator(max_decompress_ratio=5)
        findings = validator.validate(UploadInput.from_path(zip_path))
        bomb_finding = next(
            (f for f in findings if f.check == "archive_bomb"),
            None,
        )
        assert bomb_finding is not None
        assert not bomb_finding.passed

    def test_normal_zip_passes(self, tmp_path):
        """A normal zip should pass."""
        zip_path = tmp_path / "normal.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("readme.txt", "Hello, world!")
            zf.writestr("data.csv", "a,b,c\n1,2,3\n")

        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(zip_path))
        bomb_finding = next(
            (f for f in findings if f.check == "archive_bomb"),
            None,
        )
        assert bomb_finding is not None
        assert bomb_finding.passed

    def test_dangerous_contents_detected(self, tmp_path):
        """Archives containing dangerous file types should be flagged."""
        zip_path = tmp_path / "dangerous.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("innocent.txt", "hello")
            zf.writestr("backdoor.php", "<?php system($_GET['cmd']); ?>")

        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(zip_path))
        dangerous = next(
            (f for f in findings if f.check == "archive_dangerous_contents"),
            None,
        )
        assert dangerous is not None
        assert not dangerous.passed

    def test_path_traversal_in_archive(self, tmp_path):
        """Archives with path traversal entries should be flagged (Zip Slip)."""
        zip_path = tmp_path / "zipslip.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("../../etc/passwd", "root:x:0:0:root:/root:/bin/bash")

        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(zip_path))
        traversal = next(
            (f for f in findings if f.check == "archive_path_traversal"),
            None,
        )
        assert traversal is not None
        assert not traversal.passed
        assert traversal.severity.value == "critical"


class TestSVGChecks:
    def test_svg_with_script_fails(self, tmp_file):
        svg_content = b"""<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg">
  <script>alert('xss')</script>
  <rect width="100" height="100"/>
</svg>"""
        f = tmp_file("evil.svg", svg_content)
        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(f))
        script_finding = next(
            (f for f in findings if f.check == "svg_script" and not f.passed),
            None,
        )
        assert script_finding is not None
        assert script_finding.severity.value == "critical"

    def test_svg_with_onload_fails(self, tmp_file):
        svg_content = b"""<svg xmlns="http://www.w3.org/2000/svg" onload="alert('xss')">
  <rect width="100" height="100"/>
</svg>"""
        f = tmp_file("onload.svg", svg_content)
        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(f))
        has_failed = any(f.check == "svg_script" and not f.passed for f in findings)
        assert has_failed

    def test_clean_svg_passes(self, tmp_file):
        svg_content = b"""<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg">
  <rect width="100" height="100" fill="blue"/>
</svg>"""
        f = tmp_file("clean.svg", svg_content)
        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(f))
        all_passed = all(f.passed for f in findings if f.check == "svg_script")
        assert all_passed


class TestImageChecks:
    def test_image_with_php_detected(self, tmp_file):
        """Image files containing PHP code should be flagged."""
        # PNG header + PHP code
        data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100 + b"<?php system('id'); ?>"
        f = tmp_file("polyglot.png", data)
        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(f))
        embedded = next(
            (f for f in findings if f.check == "image_embedded_content"),
            None,
        )
        assert embedded is not None
        assert not embedded.passed


class TestHTMLChecks:
    def test_html_upload_flagged(self, tmp_file):
        f = tmp_file("page.html", b"<html><body>Hello</body></html>")
        validator = ContentValidator()
        findings = validator.validate(UploadInput.from_path(f))
        html_finding = next(
            (f for f in findings if f.check == "html_upload"),
            None,
        )
        assert html_finding is not None
        assert not html_finding.passed
        assert html_finding.severity.value == "high"


class TestFalsePositives:
    def test_nul_byte_in_entry_name_fails_closed(self, tmp_path):
        """zipfile truncates 'ok.txt\\0evil.exe' to 'ok.txt'; other extractors do not."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("ok.txt_evil.exe", "x")
        data = buf.getvalue().replace(b"ok.txt_evil.exe", b"ok.txt\x00evil.exe")
        # sanity: the library really does hide the second half of the name
        assert zipfile.ZipFile(io.BytesIO(data)).namelist() == ["ok.txt"]

        findings = ContentValidator().validate(UploadInput("a.zip", data))
        assert [f.check for f in findings if not f.passed] == ["archive_integrity"]
        assert not any(f.passed for f in findings)

    def test_dotdot_in_entry_name_is_not_zip_slip(self, tmp_path):
        zip_path = tmp_path / "ok.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("notes..final.txt", "hello")
            zf.writestr("dir/a..b.txt", "hello")
        findings = ContentValidator().validate(UploadInput.from_path(zip_path))
        assert not [f for f in findings if f.check == "archive_path_traversal"]

    def test_real_traversal_variants_flagged(self, tmp_path):
        for name in ["../x.txt", "a/../../x.txt", "a\\..\\x.txt", "/etc/x", "C:/x.txt"]:
            zip_path = tmp_path / "slip.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr(name, "x")
            findings = ContentValidator().validate(UploadInput.from_path(zip_path))
            assert any(f.check == "archive_path_traversal" and not f.passed for f in findings), name

    @staticmethod
    def _zip_with_mode(entries):
        """entries: (name, data, unix mode) -> zip bytes with those modes in external_attr."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data, mode in entries:
                zi = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                zi.create_system = 3
                zi.external_attr = mode << 16
                zf.writestr(zi, data)
        return buf.getvalue()

    def test_a_symlink_entry_is_flagged(self):
        data = self._zip_with_mode([("link", b"/etc", 0o120777), ("ok.txt", b"x", 0o100644)])
        findings = ContentValidator().validate(UploadInput("a.zip", data))
        hit = [f for f in findings if f.check == "archive_symlink"]
        assert len(hit) == 1 and not hit[0].passed
        assert hit[0].severity.value == "high"

    def test_a_symlink_is_flagged_even_if_the_system_byte_says_not_unix(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zi = zipfile.ZipInfo("link", date_time=(2020, 1, 1, 0, 0, 0))
            zi.create_system = 0  # claims MS-DOS, but the mode bits say symlink
            zi.external_attr = 0o120777 << 16
            zf.writestr(zi, b"/etc")
        findings = ContentValidator().validate(UploadInput("a.zip", buf.getvalue()))
        assert any(f.check == "archive_symlink" and not f.passed for f in findings)

    def test_ordinary_modes_are_not_symlinks(self):
        # regular, executable, directory, none, and the other special types (fifo, char, block,
        # socket): none of them is a symbolic link
        modes = [0o100644, 0o100755, 0o040755, 0o000000, 0o107777]
        modes += [0o010644, 0o020644, 0o060644, 0o140644]
        data = self._zip_with_mode([(f"f{i}.txt", b"x", m) for i, m in enumerate(modes)])
        findings = ContentValidator().validate(UploadInput("a.zip", data))
        assert not [f for f in findings if f.check == "archive_symlink"]

    @staticmethod
    def _plain_zip(entries, comment=b""):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in entries:
                zf.writestr(name, data)
            zf.comment = comment
        return buf.getvalue()

    def _hidden_archive_cases(self):
        benign = self._plain_zip([("a.txt", b"hi")])
        evil = self._plain_zip([("../../evil.txt", b"x")])
        # a benign archive hiding in the outer archive's end-record comment
        outer = bytearray(evil)
        eocd = outer.rfind(b"PK\x05\x06")
        outer[eocd + 20 : eocd + 22] = len(benign).to_bytes(2, "little")
        return {
            "inner_in_comment": bytes(outer[: eocd + 22]) + benign,
            "evil_then_benign": evil + benign,
            "benign_then_evil": benign + evil,
            "trailing_junk": evil + b"JUNK" * 10,
            "leading_junk": b"JUNK" * 10 + benign,
            "empty_with_leading_junk": b"JUNK" + self._plain_zip([]),
        }

    def test_data_before_or_after_the_archive_is_not_accepted(self):
        for name, data in self._hidden_archive_cases().items():
            findings = ContentValidator().validate(UploadInput("a.zip", data))
            assert [f.check for f in findings if not f.passed] == ["archive_integrity"], name

    @staticmethod
    def _rebuild_directory(data, keep, extra_before_directory=b"", duplicate_first=False):
        """Rewrite a zip so its central directory lists only the first `keep` entries.

        Local entries that are no longer listed stay in the file body: a reader that walks
        local headers still sees them, a central-directory reader does not.
        """
        zf = zipfile.ZipFile(io.BytesIO(data))
        records, pos = [], zf.start_dir
        for _ in zf.infolist():
            n, m, k = struct.unpack("<HHH", data[pos + 28 : pos + 34])
            size = 46 + n + m + k
            records.append(data[pos : pos + size])
            pos += size
        listed = records[:keep]
        if duplicate_first:
            listed = [records[0], records[0]]
        directory = b"".join(listed)
        body = data[: zf.start_dir] + extra_before_directory
        eocd = struct.pack(
            "<4s4H2LH", b"PK\x05\x06", 0, 0, len(listed), len(listed), len(directory), len(body), 0
        )
        return body + directory + eocd

    def _validate_zip(self, data):
        return ContentValidator().validate(UploadInput("a.zip", data))

    def test_an_entry_the_directory_does_not_list_is_not_accepted(self):
        data = self._plain_zip([("a.txt", b"hi"), ("evil.php", b"<?php ?>")])
        crafted = self._rebuild_directory(data, keep=1)
        # a central-directory reader sees only a.txt ...
        assert zipfile.ZipFile(io.BytesIO(crafted)).namelist() == ["a.txt"]
        # ... so the validator must not call this archive fine
        assert [f.check for f in self._validate_zip(crafted) if not f.passed] == [
            "archive_integrity"
        ]

    def test_bytes_between_the_last_entry_and_the_directory_are_not_accepted(self):
        data = self._plain_zip([("a.txt", b"hi")])
        crafted = self._rebuild_directory(data, keep=1, extra_before_directory=b"PK\x03\x04junk")
        assert [f.check for f in self._validate_zip(crafted) if not f.passed] == [
            "archive_integrity"
        ]

    def test_two_directory_records_for_one_entry_are_not_accepted(self):
        data = self._plain_zip([("a.txt", b"hi")])
        crafted = self._rebuild_directory(data, keep=1, duplicate_first=True)
        assert [f.check for f in self._validate_zip(crafted) if not f.passed] == [
            "archive_integrity"
        ]

    def test_a_local_name_that_differs_from_the_directory_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hi")]))
        data[30:35] = b"b.php"  # the local header says b.php, the directory says a.txt
        assert zipfile.ZipFile(io.BytesIO(bytes(data))).namelist() == ["a.txt"]
        assert [f.check for f in self._validate_zip(bytes(data)) if not f.passed] == [
            "archive_integrity"
        ]

    def test_local_sizes_that_differ_from_the_directory_are_not_accepted(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("a.txt", b"hello")
        data = bytearray(buf.getvalue())
        data[22:26] = (4).to_bytes(4, "little")  # local compressed size 4, directory says 5
        assert [f.check for f in self._validate_zip(bytes(data)) if not f.passed] == [
            "archive_integrity"
        ]

    def _failed(self, data):
        return [f.check for f in self._validate_zip(bytes(data)) if not f.passed]

    @staticmethod
    def _streamed_zip():
        class NoSeek(io.RawIOBase):
            def __init__(self):
                self.buf = bytearray()

            def writable(self):
                return True

            def write(self, b):
                self.buf += b
                return len(b)

        stream = NoSeek()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("a.txt", b"hello" * 1000)
        return bytes(stream.buf)

    def test_junk_after_a_data_descriptor_is_not_accepted(self):
        data = self._streamed_zip()
        assert not self._failed(data)
        # 5 junk bytes: the descriptor (12 to 24 bytes) plus 5 matches no allowed size
        crafted = self._rebuild_directory(data, keep=1, extra_before_directory=b"junk!")
        assert self._failed(crafted) == ["archive_integrity"]

    def test_a_local_header_with_different_flags_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello")]))
        data[6] |= 0x08  # local header claims a data descriptor, the directory does not
        assert self._failed(data) == ["archive_integrity"]

    def test_a_local_header_with_a_different_method_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello")]))
        assert data[8] == 0  # stored
        data[8] = 8  # local header says deflate
        assert self._failed(data) == ["archive_integrity"]

    def test_a_missing_local_header_signature_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello")]))
        data[0:4] = b"XXXX"
        assert self._failed(data) == ["archive_integrity"]

    def test_a_lying_local_zip64_size_is_not_accepted(self):
        big = io.BytesIO()
        with (
            zipfile.ZipFile(big, "w", zipfile.ZIP_STORED) as zf,
            zf.open("big.txt", "w", force_zip64=True) as f,
        ):
            f.write(b"data" * 100)
        data = bytearray(big.getvalue())
        # whatever the Python version wrote, make both local sizes the ZIP64 marker so the
        # real sizes must come from the local ZIP64 extra field
        data[18:26] = b"\xff" * 8
        assert not self._failed(data)
        name_len = struct.unpack("<H", data[26:28])[0]
        extra = 30 + name_len
        assert struct.unpack("<H", data[extra : extra + 2])[0] == 1  # ZIP64 extra field
        data[extra + 4 : extra + 12] = (999).to_bytes(8, "little")  # uncompressed size
        assert self._failed(data) == ["archive_integrity"]

    def test_a_directory_offset_the_end_record_does_not_confirm_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello"), ("b.txt", b"world")]))
        zf = zipfile.ZipFile(io.BytesIO(bytes(data)))
        assert not self._failed(data)
        shift = 7
        # a reader that trusts the declared offset looks `shift` bytes further on, while
        # python corrects for it: shift every stored entry offset and the declared offset
        pos = zf.start_dir
        for _ in zf.infolist():
            n, m, k = struct.unpack("<HHH", data[pos + 28 : pos + 34])
            old = struct.unpack("<I", data[pos + 42 : pos + 46])[0]
            data[pos + 42 : pos + 46] = struct.pack("<I", old + shift)
            pos += 46 + n + m + k
        eocd = data.rfind(b"PK\x05\x06")
        old = struct.unpack("<I", data[eocd + 16 : eocd + 20])[0]
        data[eocd + 16 : eocd + 20] = struct.pack("<I", old + shift)
        assert zipfile.ZipFile(io.BytesIO(bytes(data))).namelist() == ["a.txt", "b.txt"]
        assert self._failed(data) == ["archive_integrity"]

    def test_an_entry_count_the_end_record_does_not_confirm_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello")]))
        eocd = data.rfind(b"PK\x05\x06")
        data[eocd + 8 : eocd + 12] = struct.pack("<HH", 5, 5)  # claims five entries
        assert zipfile.ZipFile(io.BytesIO(bytes(data))).namelist() == ["a.txt"]
        assert self._failed(data) == ["archive_integrity"]

    def test_a_multi_disk_end_record_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello")]))
        eocd = data.rfind(b"PK\x05\x06")
        data[eocd + 4 : eocd + 6] = struct.pack("<H", 1)  # this disk is number 1
        assert self._failed(data) == ["archive_integrity"]

    @staticmethod
    def _descriptor_zip(
        payload,
        usize,
        crc,
        method=8,
        name=b"a.txt",
        cd_csize=None,
        descriptor="default",
        flags=0x8,
    ):
        """One entry written the streaming way: sizes zero in the local header, a data
        descriptor after the data, the real values in the central directory."""
        csize = len(payload) if cd_csize is None else cd_csize
        local = struct.pack(
            "<4s5H3L2H", b"PK\x03\x04", 20, flags, method, 0, 0x21, 0, 0, 0, len(name), 0
        )
        if descriptor == "default":
            descriptor = struct.pack("<4s3L", b"PK\x07\x08", crc, csize, usize)
        body = local + name + payload + descriptor
        directory = (
            struct.pack(
                "<4s6H3L5H2L",
                b"PK\x01\x02", 20, 20, flags, method, 0, 0x21,
                crc, csize, usize, len(name), 0, 0, 0, 0, 0, 0,
            )
            + name
        )  # fmt: skip
        eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(directory), len(body), 0)
        return body + directory + eocd

    @staticmethod
    def _deflate(data):
        import zlib

        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        return c.compress(data) + c.flush()

    def test_a_well_formed_descriptor_entry_passes(self):
        import zlib

        content = b"hello world " * 50
        data = self._descriptor_zip(self._deflate(content), len(content), zlib.crc32(content))
        assert zipfile.ZipFile(io.BytesIO(data)).read("a.txt") == content
        assert not self._failed(data)

    def test_a_hidden_header_after_the_deflate_stream_is_not_accepted(self):
        import zlib

        content = b"hello world " * 50
        real = self._deflate(content)
        hidden = (
            struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0x21, 0, 0, 0, 9, 0)
            + b"shell.php"
            + b"<?php ?>"
        )
        # the directory claims the compressed data runs to the end of the hidden entry
        data = self._descriptor_zip(real + hidden, len(content), zlib.crc32(content))
        assert zipfile.ZipFile(io.BytesIO(data)).read("a.txt") == content
        assert self._failed(data) == ["archive_integrity"]

    def test_a_stored_entry_with_a_descriptor_is_not_accepted(self):
        import zlib

        content = b"plain text"
        data = self._descriptor_zip(content, len(content), zlib.crc32(content), method=0)
        assert self._failed(data) == ["archive_integrity"]

    def test_a_descriptor_that_disagrees_with_the_directory_is_not_accepted(self):
        import zlib

        content = b"hello world " * 50
        payload = self._deflate(content)
        crc = zlib.crc32(content)
        wrong = {
            "usize": struct.pack("<4s3L", b"PK\x07\x08", crc, len(payload), 1),
            "csize": struct.pack("<4s3L", b"PK\x07\x08", crc, 1, len(content)),
            "crc": struct.pack("<4s3L", b"PK\x07\x08", crc ^ 1, len(payload), len(content)),
            "no signature but 16 bytes": struct.pack("<4L", 0, crc, len(payload), len(content)),
        }
        for label, descriptor in wrong.items():
            data = self._descriptor_zip(payload, len(content), crc, descriptor=descriptor)
            assert self._failed(data) == ["archive_integrity"], label

    def test_a_directory_crc_or_size_that_the_data_does_not_match_is_not_accepted(self):
        import zlib

        content = b"hello world " * 50
        payload = self._deflate(content)
        for label, (usize, crc) in {
            "size": (len(content) - 1, zlib.crc32(content)),
            "crc": (len(content), zlib.crc32(content) ^ 1),
        }.items():
            data = self._descriptor_zip(payload, usize, crc)
            assert self._failed(data) == ["archive_integrity"], label

    def test_valid_streams_whose_output_ends_near_a_chunk_boundary_pass(self):
        import zlib

        for extra in [0, 1, 3, 5, 100, 257, 258, 259]:
            for size in (65536 + extra, 2 * 65536 + extra):
                content = b"\x00" * size
                data = self._descriptor_zip(self._deflate(content), size, zlib.crc32(content))
                # zeros compress absurdly well, so lift the bomb-ratio limit for this test
                result = ContentValidator(max_decompress_ratio=10**9).validate(
                    UploadInput("a.zip", data)
                )
                assert not [f.check for f in result if not f.passed], size

    def test_input_is_fed_in_bounded_pieces(self, monkeypatch):
        import os
        import zlib

        content = os.urandom(300_000)
        c = zlib.compressobj(0, zlib.DEFLATED, -15)  # stored blocks: output ~ input size
        payload = c.compress(content) + c.flush()
        sizes = []
        real = zlib.decompressobj

        class Spy:
            def __init__(self):
                self._d = real(-15)

            def __getattr__(self, name):
                return getattr(self._d, name)

            def decompress(self, data, max_length=0):
                sizes.append(len(data))
                return self._d.decompress(data, max_length)

        monkeypatch.setattr(zlib, "decompressobj", lambda *a, **k: Spy())
        data = self._descriptor_zip(payload, len(content), zlib.crc32(content))
        assert not self._failed(data)
        assert max(sizes) <= 64 * 1024  # never the whole 300 KB (it would be re-copied each time)

    def test_descriptor_entries_are_not_inflated_when_the_ratio_already_fails_it(self, monkeypatch):
        import zlib

        content = b"\x00" * 2_000_000
        data = self._descriptor_zip(self._deflate(content), len(content), zlib.crc32(content))
        calls = []
        real = zlib.decompressobj
        monkeypatch.setattr(zlib, "decompressobj", lambda *a, **k: calls.append(1) or real(*a, **k))
        failed = self._failed(data)
        assert "archive_bomb" in failed and not calls

    def test_local_values_that_differ_from_the_directory_are_not_accepted(self):
        import zlib

        content = b"hello world " * 50
        good = bytearray(
            self._descriptor_zip(self._deflate(content), len(content), zlib.crc32(content))
        )
        assert not self._failed(good)
        for label, at in {"crc": 14, "csize": 18, "usize": 22}.items():
            data = bytearray(good)
            data[at : at + 4] = (12345).to_bytes(4, "little")  # local value not 0, not the real one
            assert self._failed(data) == ["archive_integrity"], label

    def test_a_local_crc_that_differs_from_the_directory_is_not_accepted(self):
        data = bytearray(self._plain_zip([("a.txt", b"hello")]))
        assert not self._failed(data)
        data[14:18] = (12345).to_bytes(4, "little")  # local CRC: not the directory's
        assert zipfile.ZipFile(io.BytesIO(bytes(data))).namelist() == ["a.txt"]
        assert self._failed(data) == ["archive_integrity"]

    def test_a_lot_of_data_after_the_end_of_the_stream_is_not_accepted(self):
        import zlib

        content = b"a" * 131_057
        c = zlib.compressobj(0, zlib.DEFLATED, -15)  # stored blocks
        stream = c.compress(content) + c.flush()
        # the stream is exactly two 64 KiB input pieces long, so the junk that follows is never
        # fed to the inflater; only the "everything was fed" rule can notice it
        assert len(stream) == 2 * 64 * 1024
        data = self._descriptor_zip(stream + b"\x00" * 200_000, len(content), zlib.crc32(content))
        assert self._failed(data) == ["archive_integrity"]

    def test_a_stream_shorter_than_the_declared_size_is_not_accepted(self):
        import zlib

        content = b"hello world " * 50
        # directory and descriptor both claim 5 bytes more than the stream holds
        data = self._descriptor_zip(self._deflate(content), len(content) + 5, zlib.crc32(content))
        assert self._failed(data) == ["archive_integrity"]

    def test_inflating_stops_at_the_declared_size(self, monkeypatch):
        import zlib

        content = b"\x00" * 5_000_000
        payload = self._deflate(content)
        produced = []
        real = zlib.decompressobj

        class Spy:
            def __init__(self):
                self._d = real(-15)

            def __getattr__(self, name):
                return getattr(self._d, name)

            def decompress(self, data, max_length=0):
                out = self._d.decompress(data, max_length)
                produced.append(len(out))
                return out

        monkeypatch.setattr(zlib, "decompressobj", lambda *a, **k: Spy())
        data = self._descriptor_zip(payload, 10, zlib.crc32(content))
        assert self._failed(data) == ["archive_integrity"]
        assert sum(produced) < 200_000  # one 64 KiB chunk, not the 5 MB the stream holds

    def test_descriptor_entries_are_not_inflated_when_the_size_limits_already_fail_it(self):
        import zlib

        content = b"hello world " * 50
        real = self._deflate(content)
        data = self._descriptor_zip(real + b"x" * 3, len(content), zlib.crc32(content))
        small = ContentValidator(max_decompress_size=100)
        failed = [f.check for f in small.validate(UploadInput("a.zip", data)) if not f.passed]
        assert "archive_size" in failed and "archive_integrity" not in failed

    def test_output_beyond_the_declared_size_is_not_inflated_without_limit(self):
        import zlib

        content = b"\x00" * 5_000_000
        payload = self._deflate(content)
        # directory claims 10 bytes: inflating must stop and fail, not allocate 5 MB
        data = self._descriptor_zip(payload, 10, zlib.crc32(content))
        assert self._failed(data) == ["archive_integrity"]

    def test_an_unexpected_error_in_the_structure_checks_fails_closed(self, monkeypatch):
        from upload_sentinel.validators import content

        def boom(*args, **kwargs):
            raise RuntimeError("unexpected")

        monkeypatch.setattr(content, "_entries_are_contiguous", boom)
        data = self._plain_zip([("a.txt", b"hello")])
        assert self._failed(data) == ["archive_integrity"]

    def test_archives_with_data_descriptors_and_zip64_still_pass(self):
        class NoSeek(io.RawIOBase):
            def __init__(self):
                self.buf = bytearray()

            def writable(self):
                return True

            def write(self, b):
                self.buf += b
                return len(b)

        stream = NoSeek()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("a.txt", b"hello" * 1000)
            zf.writestr("b.txt", b"x")
        big = io.BytesIO()
        with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as zf:
            with zf.open("big.txt", "w", force_zip64=True) as f:
                f.write(b"data" * 1000)
            zf.writestr("n.txt", b"n")
        stored = io.BytesIO()
        with zipfile.ZipFile(stored, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("d/", b"")
            zf.writestr("f.bin", os.urandom(5000))
        for name, data in {
            "descriptors": bytes(stream.buf),
            "zip64": big.getvalue(),
            "stored": stored.getvalue(),
        }.items():
            assert not [f for f in self._validate_zip(data) if not f.passed], name

    def test_a_plain_archive_comment_and_nested_zips_are_fine(self):
        inner = self._plain_zip([("in.txt", b"x")])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:  # stored: inner bytes visible
            zf.writestr("nested.dat", inner)
            zf.comment = b"made by a tool"
        for data in [buf.getvalue(), self._plain_zip([]), self._plain_zip([("a.txt", b"x")])]:
            findings = ContentValidator().validate(UploadInput("a.zip", data))
            assert not [f for f in findings if not f.passed]

    def test_symlink_is_reported_after_traversal_and_dangerous_findings(self):
        data = self._zip_with_mode(
            [("link", b"/etc", 0o120777), ("run.php", b"x", 0o100644), ("../x", b"x", 0o100644)]
        )
        checks = [f.check for f in ContentValidator().validate(UploadInput("a.zip", data))]
        failed = [c for c in checks if c.startswith("archive_") and c != "archive_bomb"]
        assert failed == ["archive_dangerous_contents", "archive_path_traversal", "archive_symlink"]

    def test_more_than_five_symlinks_are_still_one_finding_listing_five(self):
        data = self._zip_with_mode([(f"l{i}", b"/etc", 0o120777) for i in range(8)])
        hit = [
            f
            for f in ContentValidator().validate(UploadInput("a.zip", data))
            if f.check == "archive_symlink"
        ]
        assert len(hit) == 1 and "l4" in hit[0].message and "l5" not in hit[0].message

    def test_the_symlink_check_covers_office_and_jar_extensions(self):
        data = self._zip_with_mode([("link", b"/etc", 0o120777)])
        for name in ["a.docx", "a.jar", "a.xlsx"]:
            findings = ContentValidator().validate(UploadInput(name, data))
            assert any(f.check == "archive_symlink" and not f.passed for f in findings), name

    def test_svg_internal_xlink_fragment_ok(self, tmp_file):
        svg = (
            b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
            b'<defs><circle id="c" r="5"/></defs><use xlink:href="#c"/></svg>'
        )
        findings = ContentValidator().validate(UploadInput.from_path(tmp_file("ok.svg", svg)))
        assert all(f.passed for f in findings)

    def test_svg_external_href_flagged(self, tmp_file):
        svg = (
            b'<svg xmlns="http://www.w3.org/2000/svg"><image href="http://evil.example/x.png"/>'
            b"</svg>"
        )
        findings = ContentValidator().validate(UploadInput.from_path(tmp_file("ext.svg", svg)))
        assert any(f.check == "svg_script" and not f.passed for f in findings)


class TestImageRewrite:
    def test_rewrite_leaves_no_files_and_strips_trailing_data(self, tmp_path):
        import io

        import pytest

        pil_image = pytest.importorskip("PIL.Image")
        from upload_sentinel.sanitizers.image import rewrite_image

        buf = io.BytesIO()
        pil_image.new("RGB", (4, 4), "red").save(buf, format="PNG")
        dirty = buf.getvalue() + b"<?php system($_GET['c']); ?>"
        path = tmp_path / "pic.png"
        path.write_bytes(dirty)

        findings = ContentValidator(rewrite_images=True).validate(UploadInput.from_path(path))

        assert [p.name for p in tmp_path.iterdir()] == ["pic.png"]
        assert any(f.check == "image_rewrite" and f.passed for f in findings)
        assert b"<?php" not in rewrite_image(dirty)

    def test_undecodable_image_fails(self, tmp_path):
        import pytest

        pytest.importorskip("PIL")
        import struct
        import zlib

        # A readable header (so the pixel check passes) with no decodable image data after it
        body = struct.pack(">IIBBBBB", 10, 10, 8, 2, 0, 0, 0)
        ihdr = (
            struct.pack(">I", 13) + b"IHDR" + body + struct.pack(">I", zlib.crc32(b"IHDR" + body))
        )
        path = tmp_path / "bad.png"
        path.write_bytes(b"\x89PNG\r\n\x1a\n" + ihdr + b"not really a png")
        findings = ContentValidator(rewrite_images=True).validate(UploadInput.from_path(path))
        assert any(f.check == "image_rewrite" and not f.passed for f in findings)

    def test_an_unreadable_header_is_never_rewritten(self, tmp_path):
        path = tmp_path / "bad.png"
        path.write_bytes(b"\x89PNG\r\n\x1a\nnot really a png")
        findings = ContentValidator(rewrite_images=True).validate(UploadInput.from_path(path))
        assert any(f.check == "image_dimensions" and not f.passed for f in findings)
        assert not any(f.check == "image_rewrite" for f in findings)
