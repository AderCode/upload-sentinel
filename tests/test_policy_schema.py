"""spec/policy.schema.json and the Python policy parser must agree on what is valid."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

jsonschema = pytest.importorskip("jsonschema")

from upload_sentinel.policy import Policy  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "spec" / "policy.schema.json"
pytestmark = pytest.mark.skipif(not SCHEMA_PATH.exists(), reason="spec/ not available")


def ext(**kw):
    return {"rules": {"extensions": kw}}


VALID = [
    {},
    {"version": "1"},
    {"version": "1", "rules": None},
    {"rules": {"extensions": None}},
    ext(allowed=[".pdf"]),
    ext(mode="allowlist", allowed=["pdf", ".PNG"]),
    ext(mode="blocklist", blocked=[".exe"]),
    ext(allowed=None),
    ext(check_double_extensions=False, check_null_bytes=False),
    {"rules": {"content_types": {"allowed": ["application/pdf"]}}},
    {"rules": {"file_size": {"max": "10MB"}}},
    {"rules": {"file_size": {"max": " 1.5 kb "}}},
    {"rules": {"file_size": {"max": 1024}}},
    {"rules": {"file_size": {"max": None}}},
    {"rules": {"filename": {"sanitize": False, "max_length": 100, "allowed_chars": "abc"}}},
    {"rules": {"magic_bytes": {"enabled": False}}},
    {"rules": {"content": {"check": False, "rewrite_images": True}}},
    {"rules": {"malware": None}},
    {"rules": {"malware": {"engine": "clamd"}}},
    {"rules": {"malware": {"engine": "clamd", "address": "10.0.0.5:3310", "timeout": 2.5}}},
    {"rules": {"malware": {"engine": "yara", "rules_path": "/etc/rules", "timeout": 5}}},
]

INVALID = [
    {"versoin": "1"},
    {"version": 1},
    {"version": "2"},
    {"rule": {}},
    {"rules": {"extension": {}}},
    {"rules": []},
    {"rules": {"extensions": []}},
    ext(alowed=[".pdf"]),
    ext(mode="allow-list"),
    ext(allowed=[]),
    ext(allowed="pdf"),
    ext(allowed=[".pdf", ""]),
    ext(allowed=[1]),
    ext(mode="blocklist", allowed=[".pdf"]),
    ext(mode="allowlist", blocked=[".exe"]),
    ext(blocked=[".exe"]),
    ext(check_null_bytes="yes"),
    ext(check_double_extensions=None),
    {"rules": {"content_types": {"allowed": []}}},
    {"rules": {"file_size": {"max": 0}}},
    {"rules": {"file_size": {"max": -5}}},
    {"rules": {"file_size": {"max": True}}},
    {"rules": {"file_size": {"max": "10 TB"}}},
    {"rules": {"file_size": {"max": ["10MB"]}}},
    {"rules": {"filename": {"max_length": 0}}},
    {"rules": {"filename": {"max_length": "100"}}},
    {"rules": {"filename": {"max_length": True}}},
    {"rules": {"filename": {"allowed_chars": ""}}},
    {"rules": {"filename": {"sanitize": 1}}},
    {"rules": {"magic_bytes": {"enabled": "false"}}},
    {"rules": {"content": {"check": None}}},
    {"rules": {"malware": {}}},
    {"rules": {"malware": []}},
    {"rules": {"malware": {"engine": "clamav"}}},
    {"rules": {"malware": {"engine": None}}},
    {"rules": {"malware": {"address": "h:1"}}},
    {"rules": {"malware": {"engine": "clamd", "rules_path": "/r"}}},
    {"rules": {"malware": {"engine": "yara"}}},
    {"rules": {"malware": {"engine": "yara", "rules_path": "/r", "address": "h:1"}}},
    {"rules": {"malware": {"engine": "yara", "rules_path": ""}}},
    {"rules": {"malware": {"engine": "clamd", "address": ""}}},
    {"rules": {"malware": {"engine": "clamd", "timeout": 0}}},
    {"rules": {"malware": {"engine": "clamd", "timeout": True}}},
    {"rules": {"malware": {"engine": "clamd", "timeout": "10"}}},
    {"rules": {"malware": {"engine": "clamd", "enabled": False}}},
    {"rules": {"malware": {"engine": "clamd", "address": " h:1"}}},
    {"rules": {"malware": {"engine": "clamd", "timeout": 86401}}},
    {"rules": {"malware": {"engine": ["clamd"]}}},
    {"rules": {"malware": {"engine": "yara", "rules_path": 5}}},
]


@pytest.fixture(scope="module")
def validator():
    schema = json.loads(SCHEMA_PATH.read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def parses(doc) -> bool:
    try:
        Policy._from_dict(doc)
    except ValueError:
        return False
    return True


@pytest.mark.parametrize("doc", VALID, ids=lambda d: json.dumps(d))
def test_valid_policies(validator, doc):
    assert validator.is_valid(doc), [e.message for e in validator.iter_errors(doc)]
    assert parses(doc)


@pytest.mark.parametrize("doc", INVALID, ids=lambda d: json.dumps(d))
def test_invalid_policies(validator, doc):
    assert not validator.is_valid(doc)
    assert not parses(doc)


def test_example_policy_is_valid(validator):
    doc = yaml.safe_load((ROOT / "examples" / "policy.yaml").read_text())
    assert validator.is_valid(doc)
    assert parses(doc)
