"""``engine: command`` in a policy file.

The rule they enforce above all: a policy alone can never start a program. The operator must
also set ``UPLOAD_SENTINEL_ALLOW_COMMAND=1`` in the environment; without it start-up stops. The
``command`` mapping is strict and checked when the policy is parsed, but the program itself is
only looked up on ``PATH`` when the engine is built.
"""

from __future__ import annotations

import sys

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy

ALLOW = "UPLOAD_SENTINEL_ALLOW_COMMAND"
PY = sys.executable


def parse(command, **extra):
    return Policy._from_dict(
        {"rules": {"malware": {"engine": "command", "command": command, **extra}}}
    )


def exits(code, out=""):
    return {
        "argv": [PY, "-c", f"import sys; sys.stdout.write({out!r}); sys.exit({code})"],
        "signature_pattern": r": (.+) FOUND$",
    }


class TestOptIn:
    @pytest.mark.parametrize("value", [None, "", "0", "true", "yes", " 1"])
    def test_a_policy_alone_cannot_start_a_program(self, monkeypatch, value):
        if value is None:
            monkeypatch.delenv(ALLOW, raising=False)
        else:
            monkeypatch.setenv(ALLOW, value)
        with pytest.raises(ValueError, match=ALLOW):
            UploadSentinel.from_policy(parse(exits(0)))

    def test_with_the_opt_in_a_detection_fails_the_upload(self, monkeypatch):
        monkeypatch.setenv(ALLOW, "1")
        sentinel = UploadSentinel.from_policy(parse(exits(1, "s: EICAR FOUND\n"), timeout=20))
        result = sentinel.validate_bytes(b"%PDF-1.4 x", "a.pdf")
        assert not result.passed
        assert [f.message for f in result.findings if f.check == "malware_detected"]

    def test_with_the_opt_in_clean_passes(self, monkeypatch):
        monkeypatch.setenv(ALLOW, "1")
        sentinel = UploadSentinel.from_policy(parse(exits(0)))
        assert sentinel.validate_bytes(b"%PDF-1.4 x", "a.pdf").passed

    def test_the_program_is_looked_up_at_start_up_not_parse_time(self, monkeypatch):
        policy = parse({"argv": ["no-such-scanner-anywhere", "-"]})  # parses
        monkeypatch.setenv(ALLOW, "1")
        with pytest.raises(ValueError, match="not found"):
            UploadSentinel.from_policy(policy)


class TestParsing:
    def test_round_trip(self):
        command = {**exits(1), "input": "file", "clean_exit_codes": [0], "detected_exit_codes": [1]}
        command["argv"] = [*command["argv"], "{file}"]
        p = parse(command, timeout=30)
        assert Policy._from_dict(p.to_dict()).malware_command == p.malware_command

    @pytest.mark.parametrize(
        "malware",
        [
            {"engine": "command"},
            {"engine": "command", "command": None},
            {"engine": "command", "command": {}},
            {"engine": "command", "command": {"argv": "clamdscan -"}},
            {"engine": "command", "command": {"argv": []}},
            {"engine": "command", "command": {"argv": ["scan", 1]}},
            {"engine": "command", "command": {"argv": ["scan"], "shell": True}},
            {"engine": "command", "command": {"argv": ["scan"], "input": "pipe"}},
            {"engine": "command", "command": {"argv": ["scan", "{file}"]}},
            {"engine": "command", "command": {"argv": ["scan"], "input": "file"}},
            {"engine": "command", "command": {"argv": ["scan"], "detected_exit_codes": [0]}},
            {"engine": "command", "command": {"argv": ["scan"], "clean_exit_codes": [300]}},
            {"engine": "command", "command": {"argv": ["scan"], "signature_pattern": "("}},
            {"engine": "command", "command": {"argv": ["scan"]}, "url": "https://x/"},
            {"engine": "command", "command": {"argv": ["scan"]}, "address": "h:1"},
            {"engine": "command", "command": {"argv": ["scan"]}, "options": {"a": 1}},
            {"engine": "clamd", "command": {"argv": ["scan"]}},
        ],
        ids=lambda m: repr(m)[:70],
    )
    def test_invalid_sections_are_rejected(self, malware):
        with pytest.raises(ValueError):
            Policy._from_dict({"rules": {"malware": malware}})
