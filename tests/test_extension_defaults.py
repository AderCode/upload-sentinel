"""The extension check is always on: with no allowlist, the built-in dangerous list applies.

The hostile case is the plain one: ``shell.php`` with PHP in it, given to a sentinel or policy
that lists no extensions. It must fail. A policy that names a ``mode`` but no list for it is an
error, because it reads like protection and gives the reader no hint of what is checked.
"""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from upload_sentinel import Policy, UploadSentinel
from upload_sentinel.cli import main

PHP = b"<?php system($_GET[1]); ?>"


def failed(result):
    return {f.check: f.severity.value for f in result.failed_checks}


class TestLibrary:
    def test_a_bare_sentinel_blocks_dangerous_extensions(self):
        result = UploadSentinel().validate_bytes(PHP, "shell.php")
        assert not result.passed
        assert failed(result)["extension_blocklist"] == "high"

    def test_double_extension_and_null_byte_checks_are_on_by_default(self):
        result = UploadSentinel().validate_bytes(PHP, "shell.php.txt")
        assert failed(result)["double_extension"] == "critical"

    def test_switching_off_the_extra_checks_keeps_the_blocklist(self):
        sentinel = UploadSentinel(check_double_extensions=False, check_null_bytes=False)
        assert not sentinel.validate_bytes(PHP, "shell.php").passed

    def test_a_harmless_extension_still_passes(self):
        assert UploadSentinel().validate_bytes(b"hello", "notes.txt").passed

    def test_custom_blocked_extensions_add_to_the_built_in_list(self):
        sentinel = UploadSentinel(blocked_extensions=[".zzz"])
        assert not sentinel.validate_bytes(b"x", "a.zzz").passed
        assert not sentinel.validate_bytes(PHP, "a.php").passed


class TestPolicy:
    @pytest.mark.parametrize(
        "text",
        [
            "version: '1'",
            "rules: {}",
            "rules:\n  extensions: {}",
            "rules:\n  extensions:\n    check_double_extensions: false",
        ],
    )
    def test_a_policy_with_no_list_blocks_dangerous_extensions(self, text):
        sentinel = UploadSentinel.from_policy(Policy.from_yaml(text))
        result = sentinel.validate_bytes(PHP, "shell.php")
        assert not result.passed
        assert "extension_blocklist" in failed(result)

    @pytest.mark.parametrize("mode", ["allowlist", "blocklist"])
    def test_a_mode_without_its_list_is_an_error(self, mode):
        with pytest.raises(ValueError, match="mode"):
            Policy.from_yaml(f"rules:\n  extensions:\n    mode: {mode}")


class TestCli:
    def test_scan_without_extensions_fails_a_php_file(self, tmp_path):
        f = tmp_path / "shell.php"
        f.write_bytes(PHP)
        result = CliRunner().invoke(main, ["scan", str(f)])
        assert result.exit_code == 1

    def test_audit_reports_the_built_in_blocklist(self):
        result = CliRunner().invoke(main, ["audit"])
        line = next(x for x in result.output.splitlines() if "Extension Validation" in x)
        assert "Not configured" not in line
