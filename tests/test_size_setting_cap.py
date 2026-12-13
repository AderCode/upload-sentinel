"""A size setting has a ceiling (limits.max_size_setting, 2**53 bytes): a larger one is refused
when it is set, rather than loading and then making every scan raise."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.policy import Policy
from upload_sentinel.validators.file_size import MAX_SIZE_SETTING, format_size

CAP = 2**53


def test_the_ceiling_is_2_to_the_53():
    assert MAX_SIZE_SETTING == CAP


@pytest.mark.parametrize("key", ["file_size:\n    max", "content:\n    max_unpacked_size"])
@pytest.mark.parametrize(
    "value",
    [str(CAP + 1), "'8388609GB'", "'9999999999GB'", "'" + "9" * 400 + "'"],
    ids=["cap+1", "8388609GB", "9999999999GB", "400-digits"],
)
def test_policy_refuses_a_size_over_the_ceiling(key, value):
    with pytest.raises(ValueError, match="at most"):
        Policy.from_yaml(f"rules:\n  {key}: {value}\n")


@pytest.mark.parametrize("key", ["file_size:\n    max", "content:\n    max_unpacked_size"])
@pytest.mark.parametrize("value", [str(CAP), "'8388608GB'"])
def test_policy_accepts_the_ceiling(key, value):
    UploadSentinel.from_policy(Policy.from_yaml(f"rules:\n  {key}: {value}\n"))


@pytest.mark.parametrize("option", ["max_file_size", "max_unpacked_size"])
@pytest.mark.parametrize(
    "value", [CAP + 1, "9999999999GB", 10**400], ids=["cap+1", "9999999999GB", "10^400"]
)
def test_constructor_refuses_a_size_over_the_ceiling(option, value):
    with pytest.raises(ValueError, match="at most"):
        UploadSentinel(**{option: value})


@pytest.mark.parametrize("limit", ["100GB", CAP])
def test_a_large_limit_scans_a_file_from_disk(tmp_path, limit):
    p = tmp_path / "notes.txt"
    p.write_bytes(b"hello\n")
    result = UploadSentinel(max_file_size=limit).validate(p)
    assert result.passed
    upload = UploadInput.from_path(p, max_bytes=CAP)
    assert upload.data == b"hello\n" and not upload.truncated


def test_format_size_never_raises_and_matches_the_float_formula():
    assert format_size(10**400).endswith(" GB")
    for n in [0, 1, 1023, 1024, 1536, 10 * 2**20, 1288490188, 5 * 2**30 + 2**28, CAP, 2**40 + 1]:
        for unit, div in (("GB", 2**30), ("MB", 2**20), ("KB", 2**10)):
            if n >= div:
                assert format_size(n) == f"{n / div:.1f} {unit}", n
                break
        else:
            assert format_size(n) == f"{n} B"
