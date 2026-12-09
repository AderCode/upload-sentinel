"""Run the language-neutral conformance vectors in spec/vectors/ against this implementation.

Every port must pass the same corpus. A case supplies a policy, an input (filename,
content type, bytes built from parts) and the exact ordered list of findings
``(check, passed, severity)`` plus the overall ``passed`` verdict. Message text is
deliberately not compared.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from upload_sentinel.core import UploadSentinel
from upload_sentinel.models import UploadInput
from upload_sentinel.policy import Policy

VECTORS = Path(__file__).resolve().parent.parent / "spec" / "vectors"
pytestmark = pytest.mark.skipif(not VECTORS.is_dir(), reason="spec/ not available")


def _load_cases() -> list[dict]:
    cases: list[dict] = []
    for f in sorted(VECTORS.glob("*.json")):
        cases.extend(json.loads(f.read_text("utf-8"))["cases"])
    return cases


def _materialise(parts: list[dict]) -> bytes:
    out = bytearray()
    for part in parts:
        if "text" in part:
            out += part["text"].encode("utf-8")
        elif "hex" in part:
            out += bytes.fromhex(part["hex"])
        elif "repeat" in part:
            out += bytes.fromhex(part["repeat"]["hex"]) * part["repeat"]["count"]
        elif "file" in part:
            out += (VECTORS / part["file"]).read_bytes()
        else:
            raise AssertionError(f"unknown data part: {part}")
    return bytes(out)


CASES = _load_cases() if VECTORS.is_dir() else []


def test_corpus_is_not_empty():
    assert len(CASES) >= 150
    assert len({c["id"] for c in CASES}) == len(CASES), "duplicate case ids"


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_conformance(case):
    inp = case["input"]
    data = _materialise(inp["data"])
    upload = UploadInput(
        filename=inp["filename"],
        data=data,
        content_type=inp["content_type"],
        size=inp.get("declared_size", len(data)),
    )
    sentinel = UploadSentinel.from_policy(Policy._from_dict(case["policy"]))

    result = sentinel.validate_upload(upload)

    actual = [
        {"check": f.check, "passed": f.passed, "severity": f.severity.value}
        for f in result.findings
    ]
    assert actual == case["expect"]["findings"], case["description"]
    assert result.passed == case["expect"]["passed"], case["description"]
