"""Errors shared by the scanning engines."""

from __future__ import annotations


class ScanError(Exception):
    """The engine could not give a trustworthy verdict."""
