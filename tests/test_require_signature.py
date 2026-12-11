"""Opt-in: a type that cannot be verified by its signature fails instead of passing."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy

PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108020000009077532"
    "00000000c4944415478da6360f80f0000010100005f62b55f0000000049454e44ae426082"
)


def _magic(result):
    return next(f for f in result.findings if f.check == "magic_bytes")


def test_default_still_passes_an_unverifiable_type_with_a_low_finding():
    f = _magic(UploadSentinel(allowed_extensions=[".txt"]).validate_bytes(b"hi", "a.txt"))
    assert f.passed and f.severity.value == "low"


def test_require_signature_fails_an_unverifiable_type():
    s = UploadSentinel(allowed_extensions=[".txt", ".csv"], require_signature=True)
    for name in ("a.txt", "a.csv", "noext"):
        result = s.validate_bytes(b"hi", name)
        assert not result.passed, name
        f = _magic(result)
        assert not f.passed and f.severity.value == "high"


def test_require_signature_keeps_verifiable_types_passing():
    s = UploadSentinel(allowed_extensions=[".png"], require_signature=True)
    assert _magic(s.validate_bytes(PNG, "a.png")).passed


def test_require_signature_needs_the_magic_bytes_check():
    with pytest.raises(ValueError, match="require_signature needs"):
        UploadSentinel(check_magic_bytes=False, require_signature=True)


def test_policy_option_round_trips(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("version: '1'\nrules:\n  magic_bytes:\n    require_signature: true\n")
    policy = Policy.load(p)
    assert policy.require_signature is True
    assert policy.to_dict()["rules"]["magic_bytes"]["require_signature"] is True
    s = UploadSentinel.from_policy(policy)
    assert not s.validate_bytes(b"hi", "a.txt").passed


def test_policy_rejects_it_with_the_check_off(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("version: '1'\nrules:\n  magic_bytes: {enabled: false, require_signature: true}\n")
    with pytest.raises(ValueError, match="require_signature needs"):
        Policy.load(p)
