"""Property-based tests: invariants that must hold for *any* input.

The conformance vectors are hand-picked cases whose expectations come from the code itself, so
they cannot find what nobody thought of. These tests generate hostile inputs and check the
rules that must always hold: the validator never crashes, a disguised dangerous name never
passes, and a file that cannot be inspected never passes.
"""

from __future__ import annotations

import io
import zipfile

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from upload_sentinel import UploadSentinel
from upload_sentinel._spec import load
from upload_sentinel.models import UploadInput
from upload_sentinel.validators.content import ContentValidator

DANGEROUS = sorted(load("dangerous_extensions")["extensions"])
FAST = settings(
    max_examples=150,
    deadline=None,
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
def test_never_crashes_and_passed_matches_findings(filename, data, content_type):
    for sentinel in (
        UploadSentinel(),
        UploadSentinel(allowed_extensions=[".png", ".pdf", ".zip", ".svg"]),
        UploadSentinel(blocked_extensions=[".bak"], allowed_content_types=["image/png"]),
    ):
        result = sentinel.validate_bytes(data, filename, content_type)
        failing_serious = [
            f for f in result.findings if not f.passed and f.severity.name in ("CRITICAL", "HIGH")
        ]
        assert result.passed == (not failing_serious)


@FAST
@given(
    data=payloads, name=st.sampled_from(["a.zip", "a.docx", "a.jar", "a.svg", "a.png", "a.html"])
)
def test_content_checks_never_crash_on_random_bytes(data, name):
    ContentValidator().validate(UploadInput(name, data))


@FAST
@given(data=payloads)
def test_random_bytes_are_not_a_valid_zip(data):
    # Anything that is not a real archive but claims to be one must fail closed, never pass.
    try:
        zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        result = UploadSentinel().validate_bytes(data, "a.zip")
        assert not result.passed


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
    allow = UploadSentinel(allowed_extensions=[".pdf", ".png"]).validate_bytes(b"x", name)
    assert not allow.passed, name
    block = UploadSentinel(blocked_extensions=list(DANGEROUS)).validate_bytes(b"x", name)
    assert not block.passed, name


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


def build_zip(names: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.writestr(zipfile.ZipInfo(n), b"x")
    return buf.getvalue()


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
