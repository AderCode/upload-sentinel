"""Arguments of the wrong type raise a clear TypeError before any check runs, never an
AttributeError from deep inside a validator, whatever the policy."""

from __future__ import annotations

import pytest

from upload_sentinel import UploadInput, UploadSentinel

POLICIES = [UploadSentinel(), UploadSentinel(allowed_content_types=["text/plain"])]


@pytest.mark.parametrize("sentinel", POLICIES)
@pytest.mark.parametrize(
    ("args", "named"),
    [
        ((b"abc", "a.txt", 5), "content_type"),
        ((b"abc", "a.txt", b"text/plain"), "content_type"),
        ((b"abc", b"a.txt"), "filename"),
        ((b"abc", None), "filename"),
        (("abc", "a.txt"), "data"),
        ((memoryview(b"abc"), "a.txt"), "data"),
        (("a.txt", b"abc"), "data"),  # arguments swapped
    ],
)
def test_wrong_types_raise_a_type_error_naming_the_argument(sentinel, args, named):
    with pytest.raises(TypeError, match=named):
        sentinel.validate_bytes(*args)


@pytest.mark.parametrize("size", ["3", 3.0, True])
def test_a_size_that_is_not_an_int_raises(size):
    with pytest.raises(TypeError, match="size"):
        UploadInput(filename="a.txt", data=b"abc", size=size)


def test_the_right_types_still_validate():
    result = UploadSentinel().validate_bytes(b"abc", "a.txt", "text/plain")
    assert result.filename == "a.txt" and result.file_size == 3
    assert UploadSentinel().validate_bytes(bytearray(b"abc"), "a.txt").file_size == 3
