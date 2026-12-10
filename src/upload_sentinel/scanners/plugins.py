"""Scanners registered by installed packages, so a policy file can name them.

A package registers a factory (a class or other callable) under the ``upload_sentinel.scanners``
entry-point group, and a policy selects it with ``rules.malware.engine: <name>``. A policy names a
registered plugin only, never an import path, so the only code that can run is code someone
pip-installed. Loading the entry point imports that package: it is trusted like any dependency.
"""

from __future__ import annotations

from importlib.metadata import EntryPoint, entry_points
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

    from upload_sentinel.validators.malware import Scanner

GROUP = "upload_sentinel.scanners"
BUILTIN_ENGINES = ("clamd", "yara", "icap", "http", "command")


def _entry_points() -> list[EntryPoint]:
    """The installed entry points in GROUP (tests replace this)."""
    return list(entry_points(group=GROUP))


def installed_engines() -> list[str]:
    """Names of the installed scanner plugins, without importing any of them."""
    return sorted({ep.name for ep in _entry_points()})


def check_no_shadowing() -> list[EntryPoint]:
    """Refuse to start if a package registers a built-in engine's name."""
    eps = _entry_points()
    taken = sorted({ep.name for ep in eps if ep.name in BUILTIN_ENGINES})
    if taken:
        raise ValueError(
            f"An installed package registers a scanner plugin named {', '.join(taken)}, which is "
            f"a built-in engine. Refusing to start; uninstall the package that provides it."
        )
    return eps


def build_plugin_scanner(
    name: str, options: Mapping[str, object], timeout: float | None
) -> Scanner:
    """Load the plugin ``name`` and create its scanner; any problem raises ValueError."""
    found = [ep for ep in check_no_shadowing() if ep.name == name]
    if not found:
        installed = ", ".join(installed_engines()) or "none"
        raise ValueError(
            f"No scanner plugin named {name!r} is installed (installed plugins: {installed})"
        )
    if len(found) > 1:
        sources = ", ".join(ep.value for ep in found)
        raise ValueError(f"Scanner plugin {name!r} is registered more than once: {sources}")
    kwargs = dict(options)
    if timeout is not None:
        kwargs["timeout"] = timeout
    try:
        scanner = found[0].load()(**kwargs)
    except Exception as exc:  # noqa: BLE001 - any failure here is a start-up error
        raise ValueError(
            f"Scanner plugin {name!r} could not be created: {type(exc).__name__}: {exc}"
        ) from exc
    if not callable(getattr(scanner, "scan", None)):
        raise ValueError(f"Scanner plugin {name!r} returned an object without a scan() method")
    return scanner  # type: ignore[no-any-return]
