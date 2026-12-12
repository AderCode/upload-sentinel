"""Text helpers whose behaviour is part of the cross-language spec (see spec/SPEC.md).

Everything here is deliberately ASCII-only and independent of locale or of the
platform's path library, so every port can implement the identical algorithm.
"""

from __future__ import annotations

import re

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
