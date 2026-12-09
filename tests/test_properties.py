"""Property-based tests: invariants that must hold for *any* input.

The conformance vectors are hand-picked cases whose expectations come from the code itself, so
they cannot find what nobody thought of. These tests generate hostile inputs and check the
rules that must always hold: the validator never crashes, a disguised dangerous name never
passes, and a file that cannot be inspected never passes.
"""

from __future__ import annotations

import io
import os
import tempfile
import zipfile
from pathlib import Path

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from upload_sentinel import UploadSentinel
from upload_sentinel._spec import load
from upload_sentinel.models import UploadInput
from upload_sentinel.textutil import split_ext
from upload_sentinel.validators.content import ContentValidator

DANGEROUS = sorted(load("dangerous_extensions")["extensions"])
# Randomised locally (finds new counterexamples); fixed in CI so an unrelated pull request
# is never failed by a counterexample that was not there when it was reviewed.
FAST = settings(
    max_examples=150,
    deadline=None,
    derandomize=os.environ.get("CI") == "true",
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

filenames = st.text(max_size=60)
payloads = st.binary(max_size=2048)
junk_tail = st.text(alphabet=". ", max_size=4)  # Windows ignores trailing dots and spaces


def mangle_case(text: str, flips: list[bool]) -> str:
    return "".join(c.upper() if flips[i % len(flips)] else c for i, c in enumerate(text))


# ---------------------------------------------------------------- robustness


@FAST
@given(filename=filenames, data=payloads, content_type=st.none() | st.text(max_size=40))
def test_never_crashes_and_serialises_consistently(filename, data, content_type):
    for sentinel in (
        UploadSentinel(),
        UploadSentinel(allowed_extensions=[".png", ".pdf", ".zip", ".svg"]),
        UploadSentinel(blocked_extensions=[".bak"], allowed_content_types=["image/png"]),
    ):
        result = sentinel.validate_bytes(data, filename, content_type)
        as_dict = result.to_dict()
        assert as_dict["passed"] is result.passed
        assert len(as_dict["findings"]) == len(result.findings)


def failed_checks(result) -> set[str]:
    return {f.check for f in result.findings if not f.passed}


def parses_as_zip(data: bytes) -> bool:
    try:
        zipfile.ZipFile(io.BytesIO(data)).infolist()
    except Exception:
        return False
    return True


def build_zip(names: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.writestr(zipfile.ZipInfo(n), b"x")
    return buf.getvalue()


VALID_ZIP = build_zip(["a.txt", "dir/b.txt"])
# Random bytes almost never start with the zip signature, so give half of them one: that is what
# gets past the magic-byte check and reaches the archive parser.
with_signature = st.binary(max_size=2048).map(lambda b: b"PK\x03\x04" + b)


@FAST
@given(
    data=st.one_of(payloads, with_signature),
    name=st.sampled_from(["a.zip", "a.docx", "a.jar", "a.svg", "a.png", "a.html"]),
)
def test_content_checks_never_crash_on_random_bytes(data, name):
    ContentValidator().validate(UploadInput(name, data))


@FAST
@given(body=payloads)
def test_a_zip_signature_with_a_garbage_body_fails_closed(body):
    data = b"PK\x03\x04" + body
    assume(not parses_as_zip(data))
    # The signature check passes, so only the archive check can (and must) catch it.
    assert "archive_integrity" in failed_checks(UploadSentinel().validate_bytes(data, "a.zip"))


@FAST
@given(
    mode=st.sampled_from(["truncate", "flip"]),
    where=st.integers(1, 80),  # the end of the file holds the central directory and EOCD record
    flip=st.integers(1, 255),
)
def test_a_damaged_zip_that_will_not_parse_fails_closed(mode, where, flip):
    if mode == "truncate":
        data = VALID_ZIP[:-where]
    else:
        buf = bytearray(VALID_ZIP)
        buf[-where] ^= flip
        data = bytes(buf)
    assume(not parses_as_zip(data))
    assert "archive_integrity" in failed_checks(UploadSentinel().validate_bytes(data, "a.zip"))


# ---------------------------------------------------------------- disguised names


@FAST
@given(
    stem=st.text(alphabet="abcxyz019_-", min_size=1, max_size=8),
    ext=st.sampled_from(DANGEROUS),
    flips=st.lists(st.booleans(), min_size=1, max_size=6),
    tail=junk_tail,
)
def test_dangerous_extension_never_passes_an_allowlist_or_blocklist(stem, ext, flips, tail):
    name = stem + mangle_case(ext, flips) + tail
    assert split_ext(name)[1] == ext, name  # case and trailing junk normalise away
    only_extensions = {
        "check_content": False,
        "check_magic_bytes": False,
        "sanitize_filename": False,
    }
    allow = UploadSentinel(allowed_extensions=[".pdf", ".png"], **only_extensions)
    assert "extension_allowlist" in failed_checks(allow.validate_bytes(b"x", name)), name
    block = UploadSentinel(blocked_extensions=[ext], **only_extensions)
    assert "extension_blocklist" in failed_checks(block.validate_bytes(b"x", name)), name


@FAST
@given(
    stem=st.text(alphabet="abcxyz", min_size=1, max_size=6),
    ext=st.sampled_from([".png", ".pdf", ".zip", ".svg"]),
    tail=junk_tail,
)
def test_trailing_dots_and_spaces_do_not_skip_the_signature_check(stem, ext, tail):
    # A text payload is never a valid png/pdf/zip, so the signature check must always object.
    result = UploadSentinel(allowed_extensions=[ext]).validate_bytes(
        b"<?php echo 1; ?>", stem + ext + tail
    )
    assert not result.passed, stem + ext + tail


@FAST
@given(
    prefix=st.text(max_size=8),
    sep=st.sampled_from(["/", "\\", "..", "../", "..\\", "%00", "\x00"]),
    suffix=st.text(max_size=8),
)
def test_separators_traversal_and_nul_never_pass_a_filename(prefix, sep, suffix):
    name = f"{prefix}{sep}{suffix}.pdf"
    # The extension validator (which owns the null-byte check) is on when a policy sets one.
    result = UploadSentinel(allowed_extensions=[".pdf"]).validate_bytes(b"%PDF-1.4", name)
    assert not result.passed, repr(name)


@FAST
@given(
    ch=st.sampled_from([chr(c) for c in list(range(0, 32)) + [127]]),
    pos=st.integers(0, 4),
)
def test_control_characters_in_a_filename_never_pass(ch, pos):
    stem = "abcde"
    name = stem[:pos] + ch + stem[pos:] + ".pdf"
    assert not UploadSentinel().validate_bytes(b"%PDF-1.4", name).passed, repr(name)


# ---------------------------------------------------------------- archives


@FAST
@given(
    folder=st.text(alphabet="abc/", max_size=6),
    ext=st.sampled_from(DANGEROUS),
    flips=st.lists(st.booleans(), min_size=1, max_size=6),
)
def test_a_dangerous_entry_anywhere_in_a_zip_fails_it(folder, ext, flips):
    name = "dir/" + folder.strip("/") + "/run" + mangle_case(ext, flips)
    assert not UploadSentinel().validate_bytes(build_zip(["ok.txt", name]), "a.zip").passed, name


@FAST
@given(
    before=st.lists(st.sampled_from(["a", "b", "dir"]), max_size=3),
    after=st.lists(st.sampled_from(["a", "evil.txt"]), min_size=1, max_size=3),
    sep=st.sampled_from(["/", "\\"]),
)
def test_a_dotdot_component_in_a_zip_entry_fails_it(before, after, sep):
    name = sep.join([*before, "..", *after])
    assert not UploadSentinel().validate_bytes(build_zip([name]), "a.zip").passed, name


@FAST
@given(
    head=st.text(alphabet="abc", min_size=1, max_size=4),
    tail=st.text(alphabet="abc.exe", max_size=8),
)
def test_a_nul_in_a_zip_entry_name_always_fails_the_archive(head, tail):
    placeholder = head + "_" + tail
    raw = build_zip([placeholder]).replace(placeholder.encode(), (head + "\x00" + tail).encode())
    result = UploadSentinel().validate_bytes(raw, "a.zip")
    assert not result.passed


# ---------------------------------------------------------------- fail closed


@FAST
@given(data=payloads, name=st.sampled_from(["a.png", "a.pdf", "a.zip", "a.txt", "a.svg"]))
def test_an_uninspected_file_never_passes(data, name):
    upload = UploadInput(name, data[:1], size=len(data) + 10_000_000)  # claims to be larger
    assert upload.truncated
    assert not ContentValidator().validate(upload)[0].passed


@settings(max_examples=40, deadline=None, derandomize=os.environ.get("CI") == "true")
@given(extra=st.integers(1, 500), name=st.sampled_from(["big.zip", "big.png", "big.svg"]))
def test_a_file_over_the_limit_never_passes_validate(extra, name):
    # The real path for files on disk: validate(path) -> UploadInput.from_path -> size check.
    limit = 1000
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_bytes(b"x" * (limit + extra))
        result = UploadSentinel(max_file_size=limit).validate(path)
    assert not result.passed
    assert {"file_size", "content_not_inspected"} <= failed_checks(result)
