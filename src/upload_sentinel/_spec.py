"""Loads the language-neutral spec data (``spec/data/*.json``, copied into ``_data/``)."""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from typing import Any


@cache
def load(name: str) -> dict[str, Any]:
    """Load ``_data/<name>.json``."""
    text = (resources.files("upload_sentinel") / "_data" / f"{name}.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def dangerous_extensions() -> frozenset[str]:
    return frozenset(load("dangerous_extensions")["extensions"])


def dangerous_names() -> frozenset[str]:
    return frozenset(load("dangerous_extensions")["names"])


def reserved_names() -> frozenset[str]:
    return frozenset(load("reserved_names")["names"])


def mime_types() -> dict[str, set[str]]:
    return {ext: set(v) for ext, v in load("mime_types")["types"].items()}


def signatures() -> dict[str, list[tuple[int, bytes, str]]]:
    raw = load("signatures")["signatures"]
    return {
        ext: [(s["offset"], bytes.fromhex(s["hex"]), s["description"]) for s in sigs]
        for ext, sigs in raw.items()
    }


def riff_form_types() -> dict[str, bytes]:
    return {ext: v.encode("ascii") for ext, v in load("signatures")["riff_form_types"].items()}


def rules() -> dict[str, Any]:
    return load("rules")
