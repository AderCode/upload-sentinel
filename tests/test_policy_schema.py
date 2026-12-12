"""spec/policy.schema.json and the Python policy parser must agree on what is valid."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

jsonschema = pytest.importorskip("jsonschema")

from importlib.metadata import EntryPoint  # noqa: E402

from upload_sentinel.policy import Policy  # noqa: E402
from upload_sentinel.scanners import plugins  # noqa: E402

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
    ext(allowed=["7z", ".c++", ".tar_x", ".a-b"]),
    ext(mode="blocklist", blocked=[".exe"]),
    ext(check_double_extensions=False, check_null_bytes=False),
    {"rules": {"content_types": {"allowed": ["application/pdf"]}}},
    {"rules": {"file_size": {"max": "10MB"}}},
    {"rules": {"file_size": {"max": " 1.5 kb "}}},
    {"rules": {"file_size": {"max": 1024}}},
    {"rules": {"file_size": {"max": 2**53}}},
    {"rules": {"content": {"max_unpacked_size": "8388608GB"}}},
    {"rules": {"file_size": {"max": None}}},
    {"rules": {"filename": {"check": False, "max_length": 100, "allowed_chars": "abc"}}},
    {"rules": {"magic_bytes": {"enabled": False}}},
    {"rules": {"magic_bytes": {"require_signature": True}}},
    {"rules": {"content": {"block_active_content": True}}},
    {"rules": {"content": {"block_csv_formulas": True}}},
    {"rules": {"content": {"check": False, "block_csv_formulas": False}}},
    {"rules": {"magic_bytes": {"enabled": True, "require_signature": True}}},
    {"rules": {"magic_bytes": {"enabled": False, "require_signature": False}}},
    {"rules": {"content": {"check": False, "rewrite_images": True}}},
    {"rules": {"content": {"max_image_pixels": 100}}},
    {"rules": {"content": {"max_image_pixels": 9223372036854775807}}},
    {"rules": {"malware": None}},
    {"rules": {"malware": {"engine": "clamd"}}},
    {"rules": {"malware": {"engine": "clamd", "address": "10.0.0.5:3310", "timeout": 2.5}}},
    {"rules": {"malware": {"engine": "yara", "rules_path": "/etc/rules", "timeout": 5}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://av.internal:1344/avscan"}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://[::1]/srv_clamav", "timeout": 5}}},
    {"rules": {"malware": {"engine": "icap", "url": "icaps://av/avscan"}}},
    {
        "rules": {
            "malware": {"engine": "icap", "url": "icaps://av/s", "tls": {"cert_file": "c.pem"}}
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "icap",
                "url": "icaps://av/s",
                "tls": {"cert_file": "c", "key_file": "k", "key_password_env": "AV_KEY_PASS"},
            }
        }
    },
    {
        "rules": {
            "malware": {"engine": "icap", "url": "icaps://av:11344/s", "tls": {"ca_file": "c"}}
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "command",
                "command": {"argv": ["clamdscan", "--no-summary", "-"], "pass_env": ["CLAMD_CONF"]},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "command",
                "timeout": 60,
                "command": {
                    "argv": ["scanner", "--file={file}"],
                    "input": "file",
                    "clean_exit_codes": [0],
                    "detected_exit_codes": [1, 3],
                    "signature_pattern": ": (.+) FOUND$",
                },
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "https://av.example.com/v1/scan",
                "http": {
                    "verdict_field": "result.status",
                    "clean_values": ["clean"],
                    "detected_values": ["infected", True, 2],
                    "signatures_field": "result.threats",
                    "api_key_env": "AV_KEY",
                    "api_key_header": "X-API-Key",
                    "api_key_prefix": "",
                    "body": "multipart",
                    "file_field": "inputFile",
                },
                "tls": {"ca_file": "ca.pem"},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "http://127.0.0.1:8080/scan",
                "http": {
                    "verdict_field": "infected",
                    "clean_values": [False],
                    "detected_values": [True],
                },
            }
        }
    },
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
    ext(mode="allowlist"),
    ext(mode="blocklist"),
    ext(mode="allowlist", allowed=None),
    ext(mode="blocklist", blocked=None),
    ext(check_null_bytes="yes"),
    ext(check_double_extensions=None),
    {"rules": {"content_types": {"allowed": []}}},
    ext(allowed=None),
    ext(blocked=None),
    {"rules": {"content_types": {"allowed": None}}},
    ext(allowed=["*.foo"]),
    ext(allowed=["tar.gz"]),
    ext(allowed=[".pdf "]),
    ext(allowed=["."]),
    ext(allowed=[".p df"]),
    ext(allowed=[".pdf\n"]),
    ext(mode="blocklist", blocked=["*.foo"]),
    ext(mode="blocklist", blocked=[".foo "]),
    ext(mode="blocklist", blocked=[".tar.gz"]),
    {"rules": {"file_size": {"max": 0}}},
    {"rules": {"file_size": {"max": -5}}},
    {"rules": {"file_size": {"max": True}}},
    {"rules": {"file_size": {"max": "10 TB"}}},
    {"rules": {"file_size": {"max": 2**53 + 1}}},
    {"rules": {"file_size": {"max": "99999999999999999"}}},
    {"rules": {"file_size": {"max": "9" * 400 + "GB"}}},
    {"rules": {"content": {"max_unpacked_size": 2**53 + 1}}},
    {"rules": {"content": {"max_unpacked_size": "10000000000000000KB"}}},
    {"rules": {"file_size": {"max": ["10MB"]}}},
    {"rules": {"filename": {"max_length": 0}}},
    {"rules": {"filename": {"max_length": "100"}}},
    {"rules": {"filename": {"max_length": True}}},
    {"rules": {"filename": {"allowed_chars": ""}}},
    {"rules": {"filename": {"check": 1}}},
    {"rules": {"filename": {"sanitize": False}}},
    {"rules": {"magic_bytes": {"enabled": "false"}}},
    {"rules": {"magic_bytes": {"require_signature": "yes"}}},
    {"rules": {"content": {"block_active_content": "yes"}}},
    {"rules": {"content": {"check": False, "block_active_content": True}}},
    {"rules": {"content": {"block_csv_formulas": "yes"}}},
    {"rules": {"content": {"check": False, "block_csv_formulas": True}}},
    {"rules": {"magic_bytes": {"enabled": False, "require_signature": True}}},
    {"rules": {"content": {"check": None}}},
    {"rules": {"content": {"max_image_pixels": 0}}},
    {"rules": {"content": {"max_image_pixels": 1.5}}},
    {"rules": {"content": {"max_image_pixels": True}}},
    {"rules": {"content": {"max_image_pixels": "50MP"}}},
    {"rules": {"content": {"max_image_pixels": None}}},
    {"rules": {"content": {"max_image_pixels": 9223372036854775808}}},
    {"rules": {"malware": {}}},
    {"rules": {"malware": []}},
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
    {"rules": {"malware": {"engine": "pkg.mod:Scanner"}}},
    {"rules": {"malware": {"engine": "ClamD"}}},
    {"rules": {"malware": {"engine": "clamd", "options": {}}}},
    {"rules": {"malware": {"engine": "yara", "rules_path": "/r", "options": {"a": 1}}}},
    {"rules": {"malware": {"engine": "acme", "address": "h:1"}}},
    {"rules": {"malware": {"engine": "acme", "rules_path": "/r"}}},
    {"rules": {"malware": {"engine": "acme", "options": {"a": None}}}},
    {"rules": {"malware": {"engine": "acme", "options": {"a": [1]}}}},
    {"rules": {"malware": {"engine": "acme", "options": {"a-b": 1}}}},
    {"rules": {"malware": {"engine": "acme", "options": {"timeout": 1}}}},
    {"rules": {"malware": {"engine": "acme", "options": None}}},
    {"rules": {"malware": {"engine": "icap"}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://av/avscan", "tls": {"ca_file": "c"}}}},
    {"rules": {"malware": {"engine": "icap", "url": "icaps://av/s", "tls": {"verify": False}}}},
    {"rules": {"malware": {"engine": "icap", "url": "icaps://av/s", "tls": {"ca_file": ""}}}},
    {"rules": {"malware": {"engine": "icap", "url": "icaps://av/s", "tls": {"key_file": "k"}}}},
    {
        "rules": {
            "malware": {"engine": "icap", "url": "icaps://av/s", "tls": {"key_password_env": "P"}}
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "icap",
                "url": "icaps://av/s",
                "tls": {"cert_file": "c", "key_password": "x"},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "icap",
                "url": "icaps://av/s",
                "tls": {"cert_file": "c", "key_password_env": "1X"},
            }
        }
    },
    {"rules": {"malware": {"engine": "icap", "url": "icap://av/s", "tls": {"cert_file": "c"}}}},
    {"rules": {"malware": {"engine": "clamd", "tls": {"ca_file": "c"}}}},
    {"rules": {"malware": {"engine": "acme", "tls": {"ca_file": "c"}}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": ["s"]}, "tls": {}}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://av"}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://av/a b"}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://av/avscan", "address": "h:1"}}},
    {"rules": {"malware": {"engine": "icap", "url": "icap://av/avscan", "options": {"a": 1}}}},
    {"rules": {"malware": {"engine": "clamd", "url": "icap://av/avscan"}}},
    {"rules": {"malware": {"engine": "acme", "url": "icap://av/avscan"}}},
    {"rules": {"malware": {"engine": "http", "url": "https://av/scan"}}},
    {
        "rules": {
            "malware": {
                "engine": "http",
                "http": {"verdict_field": "s", "clean_values": ["c"], "detected_values": ["i"]},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "http://av.example.com/scan",
                "http": {"verdict_field": "s", "clean_values": ["c"], "detected_values": ["i"]},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "https://av/scan",
                "http": {"verdict_field": "s", "clean_values": "c", "detected_values": ["i"]},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "https://av/scan",
                "http": {"verdict_field": "s", "clean_values": ["c"], "detected_values": [None]},
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "https://av/scan",
                "http": {
                    "verdict_field": "s",
                    "clean_values": ["c"],
                    "detected_values": ["i"],
                    "api_key": "inline",
                },
            }
        }
    },
    {
        "rules": {
            "malware": {
                "engine": "http",
                "url": "https://av/scan",
                "http": {
                    "verdict_field": "s",
                    "clean_values": ["c"],
                    "detected_values": ["i"],
                    "api_key_header": "X-Key",
                },
            }
        }
    },
    {"rules": {"malware": {"engine": "icap", "url": "https://av/scan"}}},
    {"rules": {"malware": {"engine": "command"}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": "clamdscan -"}}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": []}}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": ["s"], "shell": True}}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": ["s"], "input": "pipe"}}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": ["s"], "pass_env": ["1X"]}}}},
    {"rules": {"malware": {"engine": "command", "command": {"argv": ["s"], "pass_env": "PATH"}}}},
    {
        "rules": {
            "malware": {"engine": "command", "command": {"argv": ["s"], "clean_exit_codes": [256]}}
        }
    },
    {"rules": {"malware": {"engine": "command", "command": {"argv": ["s"]}, "url": "https://x/"}}},
    {"rules": {"malware": {"engine": "clamd", "command": {"argv": ["s"]}}}},
    {
        "rules": {
            "malware": {
                "engine": "clamd",
                "http": {"verdict_field": "s", "clean_values": ["c"], "detected_values": ["i"]},
            }
        }
    },
]

# Valid by the schema, which cannot know which scanner plugins are installed; the parser refuses
# them because none is. With a plugin "acme" installed, all of them parse.
NEEDS_A_PLUGIN = [
    {"rules": {"malware": {"engine": "clamav"}}},
    {"rules": {"malware": {"engine": "acme", "timeout": 5, "options": {"u": "x", "n": 1.5}}}},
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
def test_invalid_policies(validator, doc, monkeypatch):
    # With a plugin installed, so plugin sections are refused for their shape, not their name.
    ep = EntryPoint("acme", "upload_sentinel.scanners:ClamdScanner", plugins.GROUP)
    monkeypatch.setattr(plugins, "_entry_points", lambda: [ep])
    assert not validator.is_valid(doc)
    assert not parses(doc)


@pytest.mark.parametrize("doc", NEEDS_A_PLUGIN, ids=lambda d: json.dumps(d))
def test_plugin_engines_need_an_installed_plugin(validator, doc, monkeypatch):
    assert validator.is_valid(doc)
    monkeypatch.setattr(plugins, "_entry_points", lambda: [])
    assert not parses(doc)
    name = doc["rules"]["malware"]["engine"]
    ep = EntryPoint(name, "upload_sentinel.scanners:ClamdScanner", plugins.GROUP)
    monkeypatch.setattr(plugins, "_entry_points", lambda: [ep])
    assert parses(doc)


def test_example_policy_is_valid(validator):
    doc = yaml.safe_load((ROOT / "examples" / "policy.yaml").read_text())
    assert validator.is_valid(doc)
    assert parses(doc)
