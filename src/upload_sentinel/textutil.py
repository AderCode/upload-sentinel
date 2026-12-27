"""Text helpers whose behaviour is part of the cross-language spec (see spec/SPEC.md).

Everything here is deliberately ASCII-only and independent of locale or of the
platform's path library, so every port can implement the identical algorithm.
"""

from __future__ import annotations

import codecs
import re
import unicodedata
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

ASCII_WHITESPACE = " \t\n\r\f\v"

# bytes.lower() and bytes.upper() change ASCII letters only, and every byte of a multi-byte
# UTF-8 character is 0x80 or more, so going through UTF-8 gives the ASCII-only rule at C speed
# (str.translate with a table is slow on non-ASCII text). "surrogatepass" keeps lone surrogates.


def ascii_lower(s: str) -> str:
    """Lowercase A-Z only (no Unicode or locale rules)."""
    if s.isascii():
        return s.lower()
    return s.encode("utf-8", "surrogatepass").lower().decode("utf-8", "surrogatepass")


def ascii_upper(s: str) -> str:
    """Uppercase a-z only."""
    if s.isascii():
        return s.upper()
    return s.encode("utf-8", "surrogatepass").upper().decode("utf-8", "surrogatepass")


def basename(filename: str) -> str:
    """Text after the last ``/`` or ``\\`` (both are separators on every platform)."""
    return filename[max(filename.rfind("/"), filename.rfind("\\")) + 1 :]


_SEPARATORS = re.compile(r"[/\\]")


def entry_name_parts(name: str) -> list[str]:
    """An archive entry name's parts as extractors resolve it: split on ``/`` and ``\\``,
    with each part that is empty or only dots and spaces dropped (``.``, ``...``, ``. ``;
    Windows removes trailing dots and spaces), except ``..``, which is kept so that the
    path traversal rule still sees it. ``./a//b/.`` is ``a/b``."""
    return [p for p in _SEPARATORS.split(name) if p == ".." or p.rstrip(". ")]


def is_parent_part(part: str) -> bool:
    """True if one part of a path refers to the parent folder: it is made only of dots and
    spaces and has at least two dots (``..``, ``...``, ``.. ``, ``. .``). Windows drops trailing
    dots and spaces from a part, so any of these can resolve to ``..``."""
    return not part.strip(". ") and part.count(".") >= 2


_PARENT_PART = re.compile(r"(?:^|[/\\])\.\.(?=[/\\]|$)")


def entry_file_name(name: str) -> str:
    """The name an extractor writes an archive entry under: the last part ``entry_name_parts``
    keeps, or ``""`` if it keeps none. Found from the end of the name without splitting all
    of it, so a long run of ``./`` costs no work per part."""
    end = len(name.rstrip("/\\. "))  # the last character of the last part that is not dropped
    if end == 0:
        return ".." if _PARENT_PART.search(name) else ""
    start = max(name.rfind("/", 0, end), name.rfind("\\", 0, end)) + 1
    stops = [i for i in (name.find("/", end), name.find("\\", end)) if i >= 0]
    stop = min(stops) if stops else len(name)
    # After it come only separators, dots and spaces, which are dropped except a ".." part.
    if _PARENT_PART.search(name, stop):
        return ".."
    return name[start:stop]


# A parent reference part: a run of dots and spaces that is a whole part (between separators
# or the ends). Only runs that start a part are tried, and each is read once, so a scan is
# linear in the name.
_DOT_SPACE_PART = re.compile(r"(?:^|(?<=[/\\]))[. ]+(?=[/\\]|\Z)")
_ROOTED = re.compile(r"[/\\]|[A-Za-z]:")  # absolute, UNC (two separators) or drive start


def has_parent_part(name: str) -> bool:
    """True if a part of ``name`` (split on ``/`` and ``\\``) is a parent reference."""
    return any(m.group().count(".") >= 2 for m in _DOT_SPACE_PART.finditer(name))


def is_rooted(name: str) -> bool:
    """True if ``name`` starts with ``/`` or ``\\`` (absolute or UNC) or a drive letter and
    ``:``."""
    return _ROOTED.match(name) is not None


PERCENT_DECODE_ROUNDS = 3
_ESCAPE = re.compile(rb"%(?=[0-9A-Fa-f]{2})")  # the % of a percent-escape
_DECODE_CHUNK = 1 << 16


def percent_decode(data: bytes) -> bytes:
    """``data`` with each ``%`` and two hex digits (either case) turned into that byte, in one
    pass of compiled code: each escape becomes a ``\\x`` escape (after doubling every
    backslash already there) for ``codecs.escape_decode``. The work is done a piece at a time,
    never cutting an escape, so the memory it needs beyond the result stays small."""
    if not _ESCAPE.search(data):
        return data
    out: list[bytes] = []
    i, n = 0, len(data)
    while i < n:
        j = min(i + _DECODE_CHUNK, n)
        if j < n and (k := data.rfind(b"%", j - 2, j)) >= 0:
            j = k  # an escape starting here would be cut
        piece = _ESCAPE.sub(rb"\\x", data[i:j].replace(b"\\", b"\\\\"))
        out.append(codecs.escape_decode(piece)[0])
        i = j
    return b"".join(out)


def percent_decoded_forms(name: str) -> Iterator[str]:
    """``name`` percent-decoded once, twice and three times, each form that differs from the
    one before; decoding stops early once nothing changes. A decoded form that is not UTF-8
    is read with each invalid byte as U+FFFD (ASCII characters are never lost), and the next
    round decodes the bytes, not that reading."""
    data = name.encode("utf-8", "surrogatepass")
    for _ in range(PERCENT_DECODE_ROUNDS):
        decoded = percent_decode(data)
        if decoded == data:
            return
        data = decoded
        yield data.decode("utf-8", "replace")


# What an application that restricts names to a safe set keeps: ASCII letters and digits, ".",
# "_" and "-". A name made only of these has no other form.
_PLAIN = re.compile(r"[A-Za-z0-9._-]*")
_NOT_PLAIN = re.compile(r"[^A-Za-z0-9._-]+")
_FORM_PIECE = 4096


def plain_form(name: str) -> str:
    """``name`` as an application that keeps only plain characters would store it: compatibility
    decomposed (Unicode NFKD, so a full-width or accented letter becomes its ASCII letter),
    then with every character other than ASCII letters, digits, ``.``, ``_`` and ``-`` removed."""
    if name.isascii():
        return _NOT_PLAIN.sub("", name)
    # A piece at a time: one character can decompose into eighteen, and what is kept is never
    # longer than the name. Decomposing pieces apart gives the same plain characters, since
    # only the order of combining marks (which are dropped) depends on a neighbour.
    return "".join(
        _NOT_PLAIN.sub("", unicodedata.normalize("NFKD", name[i : i + _FORM_PIECE]))
        for i in range(0, len(name), _FORM_PIECE)
    )


def stored_forms(name: str) -> list[str]:
    """The forms a base name may be stored under, each once, the name itself first: the name,
    each of its percent-decoded forms, and the plain form of each of those. An application may
    trim, decode or clean a name before it stores it, so the extension rules judge every form."""
    if _PLAIN.fullmatch(name):
        return [name]
    forms: dict[str, None] = {}
    for form in (name, *percent_decoded_forms(name)):
        forms[form] = None
        forms[plain_form(form)] = None
    return list(forms)


def split_ext(name: str) -> tuple[str, str]:
    """Split a base name into ``(stem, extension)``.

    Trailing dots and spaces are removed first: Windows ignores them, so ``shell.php.``
    and ``shell.php `` run as ``shell.php`` and must not escape an extension check.
    The extension then starts at the last ``.`` and is ASCII-lowercased. A dot at
    index 0 (hidden files such as ``.bashrc``) does not start an extension.
    """
    name = name.rstrip(". ")
    i = name.rfind(".")
    if i <= 0:
        return name, ""
    return name[:i], ascii_lower(name[i:])


def type_ext(name: str) -> str:
    """The extension that decides what a file is treated as: ``split_ext``'s, except that a
    name which is only a dot and a word (``.php``, ``.html``) has that word as its extension,
    since a server or browser may still treat it so. Used everywhere except the allowlist,
    which stays with ``split_ext`` (a name with no extension is never allowed)."""
    _, ext = split_ext(name)
    if ext:
        return ext
    stripped = name.rstrip(". ")
    return ascii_lower(stripped) if stripped.startswith(".") and len(stripped) > 1 else ""


def utf8_len(s: str) -> int:
    """Length in UTF-8 bytes (lone surrogates count as one byte, like Java/JS encoders)."""
    return len(s.encode("utf-8", "replace"))


# An environment variable name a policy may refer to (api_key_env, key_password_env, pass_env);
# policy.schema.json uses the same pattern.
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
