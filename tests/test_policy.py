"""Tests for policy parsing."""

from __future__ import annotations

import pytest

from upload_sentinel.policy import Policy


class TestPolicyParsing:
    def test_load_from_file(self, policy_file):
        policy = Policy.load(policy_file)
        assert policy.allowed_extensions == [".pdf", ".png", ".jpg", ".jpeg"]
        assert policy.max_file_size == "5MB"
        assert policy.sanitize_filename is True
        assert policy.check_magic_bytes is True

    def test_from_yaml_string(self):
        yaml = """
version: "1"
rules:
  extensions:
    mode: allowlist
    allowed: [".txt", ".csv"]
  file_size:
    max: "1MB"
"""
        policy = Policy.from_yaml(yaml)
        assert policy.allowed_extensions == [".txt", ".csv"]
        assert policy.max_file_size == "1MB"

    def test_blocklist_mode(self):
        yaml = """
version: "1"
rules:
  extensions:
    mode: blocklist
    blocked: [".exe", ".bat"]
"""
        policy = Policy.from_yaml(yaml)
        assert policy.blocked_extensions == [".exe", ".bat"]
        assert policy.allowed_extensions is None

    def test_extension_dot_prefix(self):
        """Extensions without dots should get dots added."""
        yaml = """
version: "1"
rules:
  extensions:
    mode: allowlist
    allowed: ["pdf", "png"]
"""
        policy = Policy.from_yaml(yaml)
        assert policy.allowed_extensions == [".pdf", ".png"]

    def test_to_yaml_roundtrip(self, policy_file):
        policy = Policy.load(policy_file)
        yaml_str = policy.to_yaml()
        policy2 = Policy.from_yaml(yaml_str)
        assert policy.allowed_extensions == policy2.allowed_extensions
        assert policy.max_file_size == policy2.max_file_size

    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            Policy.load("/nonexistent/policy.yaml")

    def test_invalid_yaml(self, tmp_path):
        bad = tmp_path / "bad.yaml"
        bad.write_text("just a string")
        with pytest.raises(ValueError):
            Policy.load(bad)


class TestStrictPolicyParsing:
    def test_unknown_rule_section_rejected(self):
        import pytest

        from upload_sentinel.policy import Policy

        with pytest.raises(ValueError, match="unknown key"):
            Policy.from_yaml("version: '1'\nrules:\n  extension:\n    allowed: ['.pdf']\n")

    def test_typo_inside_section_rejected(self):
        import pytest

        from upload_sentinel.policy import Policy

        with pytest.raises(ValueError, match="alowed"):
            Policy.from_yaml("rules:\n  extensions:\n    alowed: ['.pdf']\n")

    def test_unknown_top_level_key_rejected(self):
        import pytest

        from upload_sentinel.policy import Policy

        with pytest.raises(ValueError, match="unknown key"):
            Policy.from_yaml("version: '1'\nrule: {}\n")

    def test_bad_mode_rejected(self):
        import pytest

        from upload_sentinel.policy import Policy

        with pytest.raises(ValueError, match="mode"):
            Policy.from_yaml("rules:\n  extensions:\n    mode: allow-list\n")

    def test_null_rules_and_sections_ok(self):
        from upload_sentinel.policy import Policy

        assert Policy.from_yaml("version: '1'\nrules:\n").check_content is True
        assert Policy.from_yaml("rules:\n  extensions:\n").allowed_extensions is None

    def test_example_policy_still_loads(self):
        from pathlib import Path

        from upload_sentinel.policy import Policy

        Policy.load(Path(__file__).parent.parent / "examples" / "policy.yaml")
