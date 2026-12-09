"""Tests for the YARA scanner (needs the optional ``yara-python``).

The rule they enforce: a file is clean only when the rules ran to completion over the whole file
and matched nothing. A rule file that cannot be compiled, an empty rule set, a timeout or an
engine error is never read as "clean".
"""

from __future__ import annotations

import os
import time

import pytest

yara = pytest.importorskip("yara")

from upload_sentinel import UploadSentinel  # noqa: E402
from upload_sentinel.scanners import ScanError, YaraScanner  # noqa: E402

EVIL = 'rule evil_marker { strings: $a = "EVIL_MARKER_123" condition: $a }'
OTHER = 'rule php_tag { strings: $a = "<?php" condition: $a }'


class BrokenRules:
    """Stands in for compiled rules whose engine fails (yara.Rules attributes are read-only)."""

    def match(self, **kwargs):
        raise yara.Error("internal error")


def write(dirpath, name, text):
    path = dirpath / name
    path.write_text(text, encoding="utf-8")
    return path


class TestVerdicts:
    def test_clean(self):
        assert YaraScanner(source=EVIL).scan(b"hello world") == []

    def test_detection_returns_the_rule_name(self):
        assert YaraScanner(source=EVIL).scan(b"xx EVIL_MARKER_123 xx") == ["evil_marker"]

    def test_several_matching_rules_are_all_reported(self):
        scanner = YaraScanner(source=EVIL + "\n" + OTHER)
        assert sorted(scanner.scan(b"EVIL_MARKER_123 <?php")) == ["evil_marker", "php_tag"]

    def test_binary_data_with_nul_bytes(self):
        rule = "rule b { strings: $a = { DE AD BE EF } condition: $a }"
        assert YaraScanner(source=rule).scan(b"\x00\x00\xde\xad\xbe\xef\x00") == ["b"]

    def test_a_match_at_the_very_end_of_a_large_buffer_is_found(self):
        data = os.urandom(3_000_000) + b"EVIL_MARKER_123"
        assert YaraScanner(source=EVIL).scan(data) == ["evil_marker"]

    def test_empty_data_is_scanned_not_skipped(self):
        rule = "rule empty { condition: filesize == 0 }"
        assert YaraScanner(source=rule).scan(b"") == ["empty"]


class TestRuleLoading:
    def test_a_directory_of_rule_files(self, tmp_path):
        write(tmp_path, "a.yar", EVIL)
        write(tmp_path, "b.yara", OTHER)
        write(tmp_path, "notes.txt", "not a rule file")
        scanner = YaraScanner(tmp_path)
        assert scanner.scan(b"EVIL_MARKER_123") == ["evil_marker"]
        assert scanner.scan(b"<?php") == ["php_tag"]

    def test_a_single_rule_file(self, tmp_path):
        path = write(tmp_path, "one.yar", EVIL)
        assert YaraScanner(path).scan(b"EVIL_MARKER_123") == ["evil_marker"]

    def test_the_same_rule_name_in_two_files_does_not_collide(self, tmp_path):
        write(tmp_path, "a.yar", EVIL)
        write(tmp_path, "b.yar", EVIL.replace("EVIL_MARKER_123", "OTHER_MARKER"))
        scanner = YaraScanner(tmp_path)
        assert scanner.scan(b"EVIL_MARKER_123") == ["evil_marker"]
        assert scanner.scan(b"OTHER_MARKER") == ["evil_marker"]

    def test_an_empty_directory_is_an_error_not_a_scanner_that_says_clean(self, tmp_path):
        with pytest.raises(ValueError):
            YaraScanner(tmp_path)

    def test_a_missing_path_is_an_error(self, tmp_path):
        with pytest.raises(ValueError):
            YaraScanner(tmp_path / "nope")

    def test_a_file_with_no_rules_is_an_error(self, tmp_path):
        path = write(tmp_path, "empty.yar", "// nothing here\n")
        with pytest.raises(ValueError):
            YaraScanner(path)

    def test_source_with_no_rules_is_an_error(self):
        with pytest.raises(ValueError):
            YaraScanner(source="")

    def test_a_syntax_error_is_reported_at_construction(self, tmp_path):
        write(tmp_path, "bad.yar", "rule broken {")
        with pytest.raises(ValueError):
            YaraScanner(tmp_path)

    def test_one_bad_file_fails_the_whole_directory(self, tmp_path):
        write(tmp_path, "good.yar", EVIL)
        write(tmp_path, "bad.yar", "rule broken {")
        with pytest.raises(ValueError):
            YaraScanner(tmp_path)

    def test_include_directives_are_refused(self, tmp_path):
        write(tmp_path, "inc.yar", OTHER)
        main = write(tmp_path, "main.yar", 'include "inc.yar"\n' + EVIL)
        with pytest.raises(ValueError):
            YaraScanner(main)

    def test_only_private_rules_is_an_error(self):
        rule = 'private rule p { strings: $a = "X" condition: $a }'
        with pytest.raises(ValueError):
            YaraScanner(source=rule)

    def test_a_private_rule_used_by_a_public_one_is_fine(self):
        rule = 'private rule p { strings: $a = "X" condition: $a }\nrule q { condition: p }'
        assert YaraScanner(source=rule).scan(b"X") == ["q"]

    @pytest.mark.parametrize("empty", ["", "   "])
    def test_an_empty_rules_path_is_an_error(self, empty):
        with pytest.raises(ValueError):
            YaraScanner(empty)

    def test_a_huge_timeout_still_scans(self):
        assert YaraScanner(source=EVIL, timeout=1e12).scan(b"EVIL_MARKER_123") == ["evil_marker"]

    def test_both_a_path_and_source_is_ambiguous(self, tmp_path):
        with pytest.raises(ValueError):
            YaraScanner(tmp_path, source=EVIL)

    def test_neither_a_path_nor_source_is_an_error(self):
        with pytest.raises(ValueError):
            YaraScanner()

    @pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf"), True, "5"])
    def test_bad_timeouts_are_rejected(self, bad):
        with pytest.raises(ValueError):
            YaraScanner(source=EVIL, timeout=bad)


class TestFailClosed:
    def test_a_real_timeout_raises(self):
        slow = "rule slow { strings: $a = /a.*a.*a.*a.*a.*b/ condition: $a }"
        scanner = YaraScanner(source=slow, timeout=1)
        start = time.monotonic()
        with pytest.raises(ScanError) as excinfo:
            scanner.scan(b"a" * 10_000_000)
        assert isinstance(excinfo.value.__cause__, yara.TimeoutError)
        assert time.monotonic() - start < 10

    def test_an_engine_error_raises(self):
        scanner = YaraScanner(source=EVIL)
        scanner._rules = BrokenRules()
        with pytest.raises(ScanError):
            scanner.scan(b"data")

    def test_the_whole_buffer_is_handed_to_the_engine(self):
        scanner = YaraScanner(source=EVIL)
        seen = {}

        class Spy:
            def match(self, **kwargs):
                seen.update(kwargs)
                return []

        scanner._rules = Spy()
        scanner.scan(b"abcdef")
        assert seen["data"] == b"abcdef" and seen["timeout"] >= 1


class TestThroughTheValidator:
    def test_detection_fails_the_upload(self):
        sentinel = UploadSentinel(scan_malware=YaraScanner(source=EVIL))
        result = sentinel.validate_bytes(b"%PDF-1.4 EVIL_MARKER_123", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_detected" for f in result.findings)

    def test_clean_file_passes(self):
        sentinel = UploadSentinel(scan_malware=YaraScanner(source=EVIL))
        assert sentinel.validate_bytes(b"%PDF-1.4 fine", "a.pdf").passed

    def test_an_engine_error_fails_the_upload(self):
        scanner = YaraScanner(source=EVIL)
        scanner._rules = BrokenRules()
        result = UploadSentinel(scan_malware=scanner).validate_bytes(b"%PDF-1.4", "a.pdf")
        assert not result.passed
        assert any(f.check == "malware_scan_failed" for f in result.findings)
