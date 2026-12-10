"""The TLS client settings shared by the network engines (icap and http)."""

from __future__ import annotations

import ssl


def _no_password() -> bytes:
    # Without a callback, OpenSSL may stop and prompt on the terminal for an encrypted key.
    raise ValueError("the client key is encrypted: give key_password")


def tls_context(
    ca_file: str | None = None,
    cert_file: str | None = None,
    key_file: str | None = None,
    key_password: str | None = None,
) -> ssl.SSLContext:
    """A client context that checks the certificate and host name, TLS 1.2 or newer.

    ``cert_file`` (with ``key_file``, unless the key is in the same file) is a client certificate
    for servers that demand one; ``key_password`` unlocks an encrypted key.
    """
    if cert_file is None and (key_file is not None or key_password is not None):
        raise ValueError("key_file and key_password need cert_file")
    try:
        context = ssl.create_default_context(cafile=ca_file)
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"ca_file could not be loaded: {exc}") from exc
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert_file is not None:
        password = key_password if key_password is not None else _no_password
        try:
            context.load_cert_chain(cert_file, key_file, password=password)
        except (OSError, ssl.SSLError) as exc:
            raise ValueError(f"client certificate could not be loaded: {exc}") from exc
    return context


def check_tls_only(scheme: str, tls: bool, **settings: object) -> None:
    """Refuse TLS settings with a plain url: silently ignoring them would look like protection."""
    given = [name for name, value in settings.items() if value is not None]
    if given and not tls:
        raise ValueError(f"{given[0]} needs a {scheme} url; a plain url would ignore it")
