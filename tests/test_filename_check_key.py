"""rules.filename.check turns the filename check on or off; the old key says where it went."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.policy import Policy


def _load(tmp_path, body):
    p = tmp_path / "p.yaml"
    p.write_text("version: '1'\nrules:\n" + body)
    return Policy.load(p)


def test_check_false_turns_the_filename_check_off(tmp_path):
    policy = _load(tmp_path, "  filename:\n    check: false\n")
    assert policy.check_filename is False
    assert policy.to_dict()["rules"]["filename"]["check"] is False
    s = UploadSentinel.from_policy(policy)
    assert not [f for f in s.validate_bytes(b"x", "CON.txt").findings if f.check == "reserved_name"]


def test_old_sanitize_key_is_an_error_that_names_the_new_one(tmp_path):
    with pytest.raises(ValueError, match=r"rules\.filename\.sanitize was renamed to check"):
        _load(tmp_path, "  filename:\n    sanitize: false\n")
